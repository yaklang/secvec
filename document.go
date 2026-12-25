package secvec

import (
	"math"
	"math/bits"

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
	trimLen           int
	outerJSON         bool
	docOuterJSON      bool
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
	mathFoldCount     int
	serializedContent SerializedContentFlags
	benignSerialized  bool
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

func mdFenceParity(b []byte) bool {
	toggles := 0
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '`' && b[i+1] == '`' && b[i+2] == '`' && (i == 0 || b[i-1] != '`') {
			toggles++
		}
	}
	return toggles%2 == 1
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
	out := make([]byte, 0, maxBoundedDocBytes+128)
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
		if wStart > scanPos && mdFenceParity(raw[scanPos:wStart]) {
			inFence = !inFence
		}
		if len(out) > 0 {
			out = append(out, '\n')
		}
		if inFence {
			out = append(out, "```\n"...)
		}
		sStart := len(out)
		out = append(out, raw[wStart:wEnd]...)
		sEnd := len(out)
		chunks = append(chunks, docSampleMapChunk{
			sampStart: sStart,
			sampEnd:   sEnd,
			rawStart:  wStart,
			rawEnd:    wEnd,
		})
		winFenceParity := mdFenceParity(raw[wStart:wEnd])
		inFenceAfter := inFence != winFenceParity
		if inFenceAfter {
			out = append(out, "\n```\n"...)
		}
		inFence = inFenceAfter
		scanPos = wEnd
		prevEnd = wEnd
	}

	sampled := out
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
	return fullProjection.embed(raw, profile)
}

func (projection payloadProjection) embed(raw []byte, profile SensitivityProfile) PVec2x {
	if len(raw) == 0 {
		return PVec2x{}
	}
	if len(raw) <= defaultTargetSegmentBytes {
		if len(raw) <= 64 {
			if len(raw) <= 24 && isStrictCleanNumericScalar(raw) {
				return embedFastCleanNumeric(raw)
			}
			if isStrictCleanUUIDOrHex(raw) {
				return embedFastCleanUUIDOrHex(raw)
			}
		}
		eng := getRulesEngine()
		if len(raw) <= 23 && isStrictCleanAlphaIdent(raw, eng) {
			return embedFastCleanAlphaIdent(raw)
		}
		ws := eng.acquireWorkspace()
		spans, splitInfo := splitSegmentsInto(raw, defaultTargetSegmentBytes, ws.spans[:0])
		if len(spans) == 1 {
			ws.docOuterJSON = splitInfo.docOuterJSON
			var sum segmentSummary
			v2 := projection.evaluateSegmentVector(eng, ws, raw, raw, spans[0], 0, profile, splitInfo.unclosedQ, splitInfo.bracketImb, true, false, &sum)
			eng.releaseWorkspace(ws)
			finalizeSingleSegmentGenre(&v2, &sum, profile)
			return v2
		}
		// A multi-segment short value already has its complete split.
		// At exactly 2048 bytes the document path can still collapse a
		// repeated run, which would invalidate those offsets.
		if len(raw) < 2048 || !hasLongIdenticalByteRun(raw, 1024) {
			rep := projection.analyzeSegments(eng, ws, raw, profile, false, DefaultTopNFindings, spans, splitInfo)
			eng.releaseWorkspace(ws)
			return rep.AggregatedVec
		}
		eng.releaseWorkspace(ws)
	}
	rep := projection.analyzeDocument(raw, profile, false, DefaultTopNFindings)
	return rep.AggregatedVec
}

// embedUsingWorkspace is embed with a caller-owned workspace. It avoids the
// pooled workspace transition on hot worker paths. Large inputs fall back to
// the standalone document path.
func (projection payloadProjection) embedUsingWorkspace(raw []byte, profile SensitivityProfile, ws *embedWorkspace) PVec2x {
	if len(raw) == 0 || ws == nil {
		return projection.embed(raw, profile)
	}
	if len(raw) <= defaultTargetSegmentBytes {
		if len(raw) <= 64 {
			if len(raw) <= 24 && isStrictCleanNumericScalar(raw) {
				return embedFastCleanNumeric(raw)
			}
			if isStrictCleanUUIDOrHex(raw) {
				return embedFastCleanUUIDOrHex(raw)
			}
		}
		eng := getRulesEngine()
		if len(raw) <= 23 && isStrictCleanAlphaIdent(raw, eng) {
			return embedFastCleanAlphaIdent(raw)
		}
		spans, splitInfo := splitSegmentsInto(raw, defaultTargetSegmentBytes, ws.spans[:0])
		if len(spans) == 1 {
			ws.docOuterJSON = splitInfo.docOuterJSON
			var sum segmentSummary
			v2 := projection.evaluateSegmentVector(eng, ws, raw, raw, spans[0], 0, profile, splitInfo.unclosedQ, splitInfo.bracketImb, true, false, &sum)
			finalizeSingleSegmentGenre(&v2, &sum, profile)
			return v2
		}
		if len(raw) < 2048 || !hasLongIdenticalByteRun(raw, 1024) {
			rep := projection.analyzeSegments(eng, ws, raw, profile, false, DefaultTopNFindings, spans, splitInfo)
			return rep.AggregatedVec
		}
	}
	return projection.embed(raw, profile)
}

func finalizeSingleSegmentGenre(v2 *PVec2x, sum *segmentSummary, profile SensitivityProfile) {
	effAtk := sum.unfencedAtkScore
	if profile == SensitivityStrict || (sum.unfencedProseByte < 48 && sum.fencedAtkScore > effAtk && profile != SensitivityCodeAndDocSafe) {
		effAtk = sum.strictAtkScore
	}
	genre := classifySingleGenre(v2, effAtk)
	if genre != "attack" && profile != SensitivityStrict {
		switch genre {
		case "minified_js", "source_code", "tech_article":
			dampBenignDocumentPrimitives(v2)
		case "prose":
			hasStructAnomaly := v2[DimQuoteImbalance] >= 0.40 || v2[DimCommentNullSignal] >= 0.30 ||
				v2[DimBracketNesting] >= 0.28 || v2[DimSymbolDensity] >= 0.11 || maxVecPrimitive(v2) >= 0.35
			if effAtk < 0.25 && !hasStructAnomaly && !sum.hardExploit && (sum.unfencedProseByte >= 64 || sum.docArticleSignal >= 0.38) {
				dampBenignDocumentPrimitives(v2)
				if v2[Dim2xSuppressProse] < 0.90 {
					v2[Dim2xSuppressProse] = 0.90
				}
			}
		}
	}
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
	return fullProjection.analyzeDocument(raw, profile, buildFindings, topN)
}

func (projection payloadProjection) analyzeDocument(raw []byte, profile SensitivityProfile, buildFindings bool, topN int) DocumentReport {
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
	rep := projection.analyzeDocumentCore(scanRaw, profile, buildFindings, topN)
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

func (projection payloadProjection) analyzeDocumentCore(raw []byte, profile SensitivityProfile, buildFindings bool, topN int) DocumentReport {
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
	spans, splitInfo := splitSegmentsInto(raw, targetSeg, ws.spans[:0])
	return projection.analyzeSegments(eng, ws, raw, profile, buildFindings, topN, spans, splitInfo)
}

func (projection payloadProjection) analyzeSegments(eng *payloadRulesEngine, ws *embedWorkspace, raw []byte, profile SensitivityProfile, buildFindings bool, topN int, spans []SegmentSpan, splitInfo segSplitInfo) DocumentReport {
	var rep DocumentReport
	ws.docOuterJSON = splitInfo.docOuterJSON
	unclosedDocQ := splitInfo.unclosedQ
	docBracketImb := splitInfo.bracketImb
	numSegs := len(spans)
	rep.SegmentCount = numSegs
	rep.ScannedBytes = len(raw)

	// Fast single-segment path (len(raw) <= 1536B)
	if numSegs == 1 {
		var sum segmentSummary
		v2 := projection.evaluateSegmentVector(eng, ws, raw, raw, spans[0], 0, profile, unclosedDocQ, docBracketImb, true, false, &sum)
		rep.AggregatedVec = v2
		rep.MinifiedJSCoherence = v2[Dim2xSuppressMinifiedJS]
		rep.SourceCodeCoherence = v2[Dim2xSuppressSourceCode]
		unfOps := maxScratchCatSum(ws.sc)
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
	var floodCharMask [4]uint64
	var floodEval segmentSummary

	var encFloodCharMask [4]uint64
	var encFloodEval segmentSummary

	denseAtkActive := false
	var denseAtkCharMask [4]uint64
	var denseAtkEval segmentSummary

	for i := 0; i < numSegs; i++ {
		sp := spans[i]
		seg := raw[sp.Start:sp.End]
		evaluatedSegs = i + 1
		rep.ScannedBytes = sp.End
		inFenceBefore := sp.StartsFence || (curCtx&ragel.CtxCodeFenceMask) != 0

		// Once Top-N dense partial-chain, dense attack, or encoding-flood segments have saturated,
		// use the 256-bit ASCII-folded byte-presence mask to reuse prior evaluations in O(1) when zero
		// novel characters appear (while still probing the tail segment for any trailing needle!).
		skipFloodReuse := false
		skipDenseAtkReuse := false
		skipEncFloodReuse := false
		probeTail512 := false
		if !inFenceBefore && (floodActive && denseSegCount >= 2 || denseAtkActive || (encFloodDetected && encFloodSegs >= 2)) {
			cm := computeBytePresenceMask(seg)
			switch {
			case floodActive && denseSegCount >= 2 && isByteMaskSubset(cm, floodCharMask):
				if i+1 < numSegs {
					skipFloodReuse = true
				} else if len(seg) > 512 {
					probeTail512 = true
				}
				rep.TopNTruncated = true
			case denseAtkActive && i+1 < numSegs && isByteMaskSubset(cm, denseAtkCharMask):
				skipDenseAtkReuse = true
				rep.TopNTruncated = true
			case encFloodDetected && encFloodSegs >= 2 && i+1 < numSegs && isByteMaskSubset(cm, encFloodCharMask):
				skipEncFloodReuse = true
				rep.TopNTruncated = true
			}
		}

		if skipFloodReuse {
			evals[i] = floodEval
			evals[i].span = sp
			denseSegCount++
			totalUnfencedOpHits += 24
		} else if skipDenseAtkReuse {
			evals[i] = denseAtkEval
			evals[i].span = sp
			denseSegCount++
			totalUnfencedOpHits += 24
		} else if skipEncFloodReuse {
			evals[i] = encFloodEval
			evals[i].span = sp
			encFloodSegs++
		} else {
			segInitCtx := curCtx
			if !sp.StartsFence && sp.Kind != SegKindMarkdownFence && sp.Kind != SegKindHTMLCodeBlock {
				segInitCtx = 0
			}
			scanSeg := seg
			if probeTail512 {
				scanSeg = seg[len(seg)-512:]
			}
			throttleEnc := encFloodSegs >= 2 && i+1 < numSegs
			endCtx, segOpHits, segIsDense, segIsEncFlood := evalStreamedSegment(
				eng, ws, scanSeg, throttleEnc, sp, segInitCtx, &evals[i],
			)
			if probeTail512 && len(seg) > len(scanSeg) && evals[i].needleRelFrom >= 0 {
				off := int32(len(seg) - len(scanSeg))
				evals[i].needleRelFrom += off
				evals[i].needleRelTo += off
			}
			segHasFence := ws.sc.TrackTotalFenceToggles(ragel.TrackRaw) > 0
			if segHasFence {
				anySpanFenced = true
			}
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
					if len(seg) >= 5120 {
						denseSegCount++
					}
				}
			}
			if segIsEncFlood && evals[i].strictAtkScore < 0.48 {
				encFloodSegs++
				encFloodEval = evals[i]
				encCM := computeBytePresenceMask(seg)
				for w := 0; w < 4; w++ {
					encFloodCharMask[w] |= encCM[w]
				}
				if encFloodSegs >= 2 {
					encFloodDetected = true
				}
			}
			if !denseAtkActive && segIsDense && !evals[i].hasEnc && !evals[i].inCodeFence && !segHasFence &&
				evals[i].unfencedAtkScore >= 0.80 {
				denseAtkActive = true
				denseAtkCharMask = computeBytePresenceMask(seg)
				denseAtkEval = evals[i]
			}
			if !floodActive && segIsDense && !evals[i].hasEnc && !evals[i].inCodeFence && !segHasFence &&
				evals[i].unfencedAtkScore < 0.48 {
				if segOpHits >= 12 || evals[i].maxChainDepth <= 0.50 || floodPrimed {
					floodActive = true
					floodCharMask = computeBytePresenceMask(seg)
					floodEval = evals[i]
				} else {
					floodPrimed = true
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

		// Streaming Top-N Attack Early Bailout: once topN irrevocable unfenced attack segments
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
	outerDocJSON := splitInfo.docOuterJSON
	denomSeg := float64(maxInt(nonTrivialSegs, 1))
	if !outerDocJSON && !splitInfo.docStartsMarkup && maxPacker < 0.50 && maxWebshellIn < 0.50 {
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
		winVec := projection.evaluateSegmentVector(eng, ws, focusBytes, focusBytes, SegmentSpan{Start: 0, End: len(focusBytes)}, 0, SensitivityStrict, true, 1, false, false, &dummy)
		if maxVecPrimitive(&winVec) < 0.25 && len(focusBytes) < len(winBytes) {
			winVec = projection.evaluateSegmentVector(eng, ws, winBytes, winBytes, SegmentSpan{Start: 0, End: len(winBytes)}, 0, SensitivityStrict, true, 1, false, false, &dummy)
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
					segVec = projection.evaluateSegmentVector(eng, ws, sb, sb, SegmentSpan{Start: 0, End: len(sb)}, 0, SensitivityStrict, true, 1, false, false, &dummy)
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
		if !evals[i].inCodeFence && evals[i].trimLen >= 48 {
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
	baseVec := projection.evaluateSegmentVector(eng, ws, raw, repSeg, repSpan, 0, profile, unclosedDocQ, docBracketImb, false, reuseClean, &repSum)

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
		c := asciiLowerLUT[b[i]]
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

func trackCatSum(sc *ragel.Scratch, tk ragel.TrackKind) int {
	hits := sc.TrackCatHits(tk)
	if hits == nil {
		return 0
	}
	sum := 0
	for i := 0; i < NumOperatorCats; i++ {
		sum += int(hits[i])
	}
	return sum
}

func maxScratchCatSum(sc *ragel.Scratch) int {
	best := trackCatSum(sc, ragel.TrackRaw)
	if sc.Stats.HasDecoded {
		if d := trackCatSum(sc, ragel.TrackDecoded); d > best {
			best = d
		}
	}
	return best
}

// activeChainMask is a union of possible witnesses, including partially
// matched chains. Scoring and evidence still use each track independently.
func activeChainMask(sc *ragel.Scratch, hasDec, hasB64 bool) uint64 {
	m := sc.TrackActiveChainMask(ragel.TrackRaw)
	if hasDec {
		m |= sc.TrackActiveChainMask(ragel.TrackDecoded)
	}
	if hasB64 {
		m |= sc.TrackActiveChainMask(ragel.TrackBase64)
	}
	return m
}

func hasAnyChainActivity(sc *ragel.Scratch, numChains int, hasDec, hasB64 bool) bool {
	if numChains <= 64 {
		m := activeChainMask(sc, hasDec, hasB64)
		return m != 0
	}
	for c := 0; c < numChains; c++ {
		cid := ragel.ChainID(c)
		if sc.TrackChainHits(ragel.TrackRaw, cid) > 0 || sc.TrackChainDepth(ragel.TrackRaw, cid) > 0 {
			return true
		}
		if hasDec && (sc.TrackChainHits(ragel.TrackDecoded, cid) > 0 || sc.TrackChainDepth(ragel.TrackDecoded, cid) > 0) {
			return true
		}
		if hasB64 && (sc.TrackChainHits(ragel.TrackBase64, cid) > 0 || sc.TrackChainDepth(ragel.TrackBase64, cid) > 0) {
			return true
		}
	}
	return false
}

func hasUnfencedRawOrDecFlag(sc *ragel.Scratch, hasDec bool, f ragel.FlagID) bool {
	if sc.TrackHasUnfencedFlag(ragel.TrackRaw, f) {
		return true
	}
	return hasDec && sc.TrackHasUnfencedFlag(ragel.TrackDecoded, f)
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

func scanSegmentWithOpts(
	eng *payloadRulesEngine,
	ws *embedWorkspace,
	seg []byte,
	sp SegmentSpan,
	initCtx ragel.ContextFlag,
	opts ragel.StreamOptions,
	out *segmentSummary,
) (endCtx ragel.ContextFlag, opHits int) {
	if len(seg) == 0 {
		*out = segmentSummary{
			span:            sp,
			dominantChainID: -1,
			needleRelFrom:   -1,
			needleRelTo:     -1,
		}
		return initCtx, 0
	}

	endCtx, _ = eng.prog.ScanStream(seg, initCtx, opts, ws.sc)
	opHits = summarizePreScannedSegment(eng, ws, seg, sp, initCtx, out)
	return endCtx, opHits
}

func summarizePreScannedSegment(
	eng *payloadRulesEngine,
	ws *embedWorkspace,
	seg []byte,
	sp SegmentSpan,
	initCtx ragel.ContextFlag,
	out *segmentSummary,
) int {
	*out = segmentSummary{
		span:            sp,
		docOuterJSON:    ws != nil && ws.docOuterJSON,
		dominantChainID: -1,
		needleRelFrom:   -1,
		needleRelTo:     -1,
	}
	if len(seg) == 0 {
		return 0
	}
	ws.cv.syncFromStats(&ws.sc.Stats)
	out.trimLen = ws.sc.Stats.RawTrim.TrimLen

	hasDec := ws.cv.hasDecoded
	hasB64 := ws.cv.b64Len > 0
	hasHigh := ws.sc.Stats.HighBytes > 0
	out.hasEnc = hasDec || hasB64

	populateGenreSignalsFromScratch(eng, ws.sc, seg, out)
	opHits := maxScratchCatSum(ws.sc)

	javaMagic := ws.sc.HasFlag(eng.flags.javaSerMagic)
	if !hasAnyChainActivity(ws.sc, eng.prog.NumChains(), hasDec, hasB64) && !javaMagic {
		out.zeroChainHits = true
		applyZeroHitFallbackSignals(eng, ws, seg, sp, initCtx, hasDec, hasHigh, false, out)
		return opHits
	}

	summarizeAttackChains(eng, ws, seg, sp, initCtx, hasDec, hasB64, hasHigh, javaMagic, out)
	return opHits
}

// evalStreamedSegment evaluates one L1-cache-resident segment in a single Ragel ScanStream pass.
func evalStreamedSegment(
	eng *payloadRulesEngine,
	ws *embedWorkspace,
	seg []byte,
	throttleEncFlood bool,
	sp SegmentSpan,
	initCtx ragel.ContextFlag,
	out *segmentSummary,
) (endCtx ragel.ContextFlag, segOpHits int, segIsDense bool, segIsEncFlood bool) {
	maxDec := 8192
	if throttleEncFlood && len(seg) > 512 && isHighDensityEscapeSlice(seg) {
		maxDec = 512
		segIsEncFlood = true
	}
	// Multi-segment document triage never consumes regexDef or configLog TrackStates;
	// for >512B segments, uriRedir and shortShellTail are also unused.
	skipSubs := (uint64(1) << eng.subs.regexDef) | (uint64(1) << eng.subs.configLog)
	if len(seg) > 512 {
		skipSubs |= (uint64(1) << eng.subs.uriRedir) | (uint64(1) << eng.subs.shortShellTail)
	}
	opts := ragel.StreamOptions{
		EnableInlineDecode:    true,
		MaxDecodeBytes:        maxDec,
		EnableBase64Peek:      true,
		CollectMorphology:     true,
		SkipSubMachines:       skipSubs,
		SkipLegacyMaterialize: true,
	}
	endCtx, segOpHits = scanSegmentWithOpts(eng, ws, seg, sp, initCtx, opts, out)

	if !segIsEncFlood && len(seg) >= 1024 &&
		(ws.cv.urlEncBytes*3 >= len(seg) || ws.cv.hexUniEsc >= 32 || ws.cv.htmlEntCount >= 32) {
		segIsEncFlood = true
	}
	hasFence := (initCtx&ragel.CtxCodeFenceMask) != 0 || sp.StartsFence ||
		sp.Kind == SegKindMarkdownFence || sp.Kind == SegKindHTMLCodeBlock ||
		ws.sc.TrackTotalFenceToggles(ragel.TrackRaw) > 0
	if !hasFence && ((segOpHits >= 20 && len(seg) >= 1280) || (segOpHits >= 14 && len(seg) >= 640 && segOpHits*64 >= len(seg))) {
		segIsDense = true
	}
	return endCtx, segOpHits, segIsDense, segIsEncFlood
}

// scanSegmentSummary runs a single-pass Ragel ScanStream on seg with full morphology,
// window entropy, and 12-d sketch accumulation ready for evaluateSegmentVector.
func scanSegmentSummary(eng *payloadRulesEngine, ws *embedWorkspace, seg []byte, sp SegmentSpan, initCtx ragel.ContextFlag, out *segmentSummary) ragel.ContextFlag {
	opts := summaryStreamOptions(eng, len(seg))
	endCtx, _ := scanSegmentWithOpts(eng, ws, seg, sp, initCtx, opts, out)
	return endCtx
}

const summaryDecodeBytes = 8192

func summaryStreamOptions(eng *payloadRulesEngine, n int) ragel.StreamOptions {
	skipSubs := (uint64(1) << eng.subs.regexDef) | (uint64(1) << eng.subs.configLog)
	if n > 512 {
		skipSubs |= (uint64(1) << eng.subs.uriRedir) | (uint64(1) << eng.subs.shortShellTail)
	}
	return ragel.StreamOptions{
		EnableInlineDecode:    true,
		MaxDecodeBytes:        summaryDecodeBytes,
		EnableBase64Peek:      true,
		CollectMorphology:     true,
		RoleLUT:               &syntaxRoleLUT,
		EnableWindowEntropy:   true,
		EnableSketch12:        true,
		SkipSubMachines:       skipSubs,
		SkipLegacyMaterialize: true,
	}
}

func applyZeroHitFallbackSignals(
	eng *payloadRulesEngine,
	ws *embedWorkspace,
	seg []byte,
	sp SegmentSpan,
	initCtx ragel.ContextFlag,
	hasDec, hasHigh, javaMagic bool,
	out *segmentSummary,
) {
	sc := ws.sc
	unfenced := (initCtx&ragel.CtxCodeFenceMask) == 0 && !sp.StartsFence
	if unfenced {
		flagURLCue := hasRawOrDecFlag(sc, hasDec, eng.flags.urlAuthCue)
		flagRedirCue := hasRawOrDecFlag(sc, hasDec, eng.flags.openRedirHint)
		flagInternalSSRF := hasRawOrDecFlag(sc, hasDec, eng.flags.internalSSRFHost)
		flagHighRiskSSRF := hasRawOrDecFlag(sc, hasDec, eng.flags.highRiskSSRF)
		flagOASTCanary := hasRawOrDecFlag(sc, hasDec, eng.flags.oastCanaryHost)
		flagXMLDoc := hasRawOrDecFlag(sc, hasDec, eng.flags.xmlEntityOrDoc)
		hasShellDelim := hasDec || sc.Stats.Freq[';']+sc.Stats.Freq['|']+sc.Stats.Freq['&']+sc.Stats.Freq['\\']+sc.Stats.Freq['\n'] > 0
		if flagURLCue || flagRedirCue || hasShellDelim {
			activeRedirTr := ragel.TrackRaw
			if hasDec {
				activeRedirTr = ragel.TrackDecoded
			}
			var obfSSRF float32
			if flagURLCue {
				obfSSRF = float32(sc.TrackReg(activeRedirTr, eng.regs.obfSSRFRisk)) * 0.01
			}
			if len(seg) <= 512 {
				var bareRedir, ctxRedir float32
				if flagURLCue {
					bareRedir = float32(sc.TrackReg(activeRedirTr, eng.regs.bareOpenRedirScore)) * 0.01
				}
				if flagRedirCue && !flagInternalSSRF && !flagXMLDoc {
					ctxRedir = evalOpenRedirFromScratch(sc, activeRedirTr, flagOASTCanary, eng)
				}
				if rScore := maxF32(bareRedir, ctxRedir); rScore > out.unfencedAtkScore {
					out.unfencedAtkScore = rScore
					if rScore > out.strictAtkScore {
						out.strictAtkScore = rScore
					}
					out.maxChainDepth = 1.0
					out.dominantChainID = int(eng.ids.openRedirect)
					out.needleRelFrom = 0
					out.needleRelTo = int32(len(seg))
				}
				if obfSSRF > 0 {
					adjSSRF := obfSSRF
					if adjSSRF < 0.90 && !trackHasByte(sc, activeRedirTr, '?') && !out.outerJSON &&
						(out.unfencedProseByte >= 24 || out.docArticleSignal >= 0.35 || out.proseSignal >= 0.30 || hasHigh) && !flagHighRiskSSRF {
						adjSSRF *= 0.20
					}
					if adjSSRF > out.unfencedAtkScore {
						out.unfencedAtkScore = adjSSRF
						if adjSSRF > out.strictAtkScore {
							out.strictAtkScore = adjSSRF
						}
						out.maxChainDepth = 1.0
						out.dominantChainID = int(eng.ids.ssrfInternal)
						out.needleRelFrom = 0
						out.needleRelTo = int32(len(seg))
					}
				}
				if hasShellDelim && out.unfencedAtkScore < 0.92 && hasTrailingBareShellCmdTrack(sc, activeRedirTr, eng) {
					hasMDPunct := out.docArticleSignal >= 0.35 || out.proseSignal >= 0.30 || hasHigh ||
						sc.TrackHasFlag(ragel.TrackRaw, eng.flags.mdBulletOrTableLine) || sc.TrackHasFlag(ragel.TrackRaw, eng.flags.mdSOIPipeOrH1) ||
						(sc.Stats.QuotesTick >= 2 && sc.Stats.Freq[' '] >= 3 && !sc.TrackHasFlag(ragel.TrackRaw, eng.flags.startsMarkupEsc))
					isDocProsePara := !out.outerJSON && (out.unfencedProseByte >= 24 || hasMDPunct)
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
			if obfSSRF >= 0.88 || (hasDec && flagURLCue && float32(sc.TrackReg(ragel.TrackRaw, eng.regs.obfSSRFRisk))*0.01 >= 0.88) {
				out.hardExploit = true
			}
		}
	}
	if javaMagic {
		if out.strictAtkScore < 0.94 {
			out.strictAtkScore = 0.94
		}
		if unfenced && out.unfencedAtkScore < 0.94 {
			out.unfencedAtkScore = 0.94
			out.dominantChainID = int(eng.ids.deserJavaJSON)
			idx := int(sc.TrackReg(ragel.TrackRaw, eng.regs.javaSerMagicOffset)) - 1
			if idx < 0 {
				idx = 0
			}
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
	sp SegmentSpan,
	initCtx ragel.ContextFlag,
	hasDec, hasB64, hasHigh, javaMagic bool,
	out *segmentSummary,
) {
	sc := ws.sc

	hasMDPunct := out.docArticleSignal >= 0.35 || out.proseSignal >= 0.30 || hasHigh ||
		sc.TrackHasFlag(ragel.TrackRaw, eng.flags.mdBulletOrTableLine) || sc.TrackHasFlag(ragel.TrackRaw, eng.flags.mdSOIPipeOrH1) ||
		(sc.Stats.QuotesTick >= 2 && sc.Stats.Freq[' '] >= 3 && !sc.TrackHasFlag(ragel.TrackRaw, eng.flags.startsMarkupEsc))
	isDocProsePara := !sp.StartsFence && (initCtx&ragel.CtxCodeFenceMask) == 0 && !out.outerJSON &&
		(out.unfencedProseByte >= 24 || hasMDPunct)
	isDocOrCodeCtx := isDocProsePara || (!sp.StartsFence && !out.outerJSON &&
		(out.minJSSignal >= 0.25 || out.sourceCodeSignal >= 0.25 || sc.Stats.Freq['\n'] >= 2))
	numAtkChains := int(eng.ids.numAttackChains)
	var bestRawUnf float32
	var bestUnfDepth float32

	hasDotSleepOnly := sc.TrackHasFlag(ragel.TrackRaw, eng.flags.dotSleep) && !sc.TrackHasFlag(ragel.TrackRaw, eng.flags.sqlSleepCall)
	var jsxOrActionsChecked, jsxOrActionsVal bool

	flagHighRiskSSRF := hasRawOrDecFlag(sc, hasDec, eng.flags.highRiskSSRF)
	flagNonFileDangerScheme := hasRawOrDecFlag(sc, hasDec, eng.flags.nonFileDangerScheme)
	flagHighRiskFile := hasRawOrDecFlag(sc, hasDec, eng.flags.highRiskFile)

	activeMask := activeChainMask(sc, hasDec, hasB64)
	if numAtkChains < 64 {
		activeMask &= (uint64(1) << numAtkChains) - 1
	}

	for activeMask != 0 {
		c := bits.TrailingZeros64(activeMask)
		activeMask &= activeMask - 1
		if c >= numAtkChains {
			break
		}
		cid := ragel.ChainID(c)
		rawStrictBase := chainActivationScore(sc, hasDec, hasB64, cid, false)
		if rawStrictBase == 0 {
			continue
		}
		rawUnfBase := chainActivationScore(sc, hasDec, hasB64, cid, true)
		weight := float32(1.0)
		rawUnfHits := sc.TrackUnfencedHits(ragel.TrackRaw, cid)
		rawSF, rawST := sc.TrackUnfencedSpan(ragel.TrackRaw, cid)

		// Universal structural guards (apply across all segments before genre weighting):
		// 1. HTML entity semicolon guard: "&#34;chown&#34;" must never match ";chown&" in cmd_shell_exec
		if cid == eng.ids.cmdShellExec && rawUnfHits > 0 &&
			isPrecededByHTMLEntitySemicolon(seg, rawSF) {
			weight = 0.05
		}
		// 2. Non-script HTML tag (<img ... />, <video ... />) that closed '>' before prose mentions fetch()/location,
		//    or normal nested HTML container <a href="..."><img src="..." /></a> without <script/on*=/javascript:
		if cid == eng.ids.xssDangerTagSink && rawUnfHits > 0 {
			if hasBenignClosedTagBeforeSink(sc, &eng.subs, seg, rawSF, rawST) {
				weight = 0.12
			}
		}
		if cid == eng.ids.xssBreakoutTag && rawUnfHits > 0 {
			if hasBenignHTMLContainerBeforeTag(sc, &eng.subs, seg, rawSF, rawST) {
				weight = 0.12
			}
		}
		// 3. React/MDX JSX prop={{ ... }} or GitHub Actions ${{ ... }} without SSTI gadgets
		if cid == eng.ids.sstiExprGadget {
			if !jsxOrActionsChecked {
				jsxOrActionsChecked = true
				jsxOrActionsVal = sc.TrackHasFlag(ragel.TrackRaw, eng.flags.styleDoubleBrace) ||
					sc.TrackHasFlag(ragel.TrackRaw, eng.flags.actionsDoubleBrace) ||
					isJSXOrActionsDoubleBracesTrack(sc, ragel.TrackRaw, &eng.flags) ||
					(hasDec && isJSXOrActionsDoubleBracesTrack(sc, ragel.TrackDecoded, &eng.flags))
			}
			if jsxOrActionsVal {
				weight = 0.12
			}
		}
		// 4. Go/Java/Python method calls like time.Sleep(...) or Thread.sleep(...) are not SQL SLEEP()
		if (cid == eng.ids.sqlTimeDirect || cid == eng.ids.sqlTimeBlind) && hasDotSleepOnly {
			weight = 0.05
		}

		if (cid == eng.ids.pathDotDotSingle || cid == eng.ids.pathDotDotMulti) && isDocOrCodeCtx {
			if isBenignRelativeDocOrCodePathTrack(sc, ragel.TrackRaw, &eng.flags, seg) {
				weight = 0.15
			}
		} else if cid == eng.ids.webshellExecBare {
			weight = 0.58
			if isDocProsePara {
				weight = 0.22
			}
		} else if cid == eng.ids.sqlSelectFrom {
			if rawUnfHits == 0 && (!hasDec || sc.TrackUnfencedHits(ragel.TrackDecoded, cid) == 0) {
				weight = 0.45
			} else if isDocProsePara && ((sc.Stats.QuotesSingle == 0 && sc.Stats.QuotesDouble == 0 && sc.Stats.Freq[';'] == 0) || isChainInInlineDocCode(seg, sc, &eng.subs, cid, hasDec)) {
				weight = 0.22
			}
		} else if isDocProsePara && weight > 0.25 {
			inInlineCode := isChainInInlineDocCode(seg, sc, &eng.subs, cid, hasDec)
			switch cid {
			case eng.ids.ssrfInternal, eng.ids.ssrfDangerScheme:
				mdLocalFileLink := cid == eng.ids.ssrfDangerScheme &&
					sc.TrackHasFlag(ragel.TrackRaw, eng.flags.mdFileLink) &&
					sc.TrackUnfencedHits(ragel.TrackRaw, eng.ids.pathSensitiveFile) == 0 &&
					sc.TrackUnfencedHits(ragel.TrackRaw, eng.ids.pathDotDotSingle) == 0 &&
					!sc.TrackHasFlag(ragel.TrackRaw, eng.flags.xmlEntityOrDoc) &&
					!flagNonFileDangerScheme
				bareNoHost := !inInlineCode && !mdLocalFileLink && cid == eng.ids.ssrfDangerScheme &&
					!sc.TrackHasFlag(ragel.TrackRaw, eng.flags.dangerSchemeWithHost)
				if inInlineCode || mdLocalFileLink || (cid == eng.ids.ssrfInternal && !flagHighRiskSSRF) || bareNoHost {
					weight = 0.20
				}
			case eng.ids.pathDotDotSingle, eng.ids.pathDotDotMulti:
				if inInlineCode {
					weight = 0.18
				}
			case eng.ids.pathSensitiveFile:
				if inInlineCode ||
					((sc.TrackUnfencedHits(ragel.TrackRaw, eng.ids.pathDotDotSingle) == 0 || isBenignRelativeDocOrCodePathTrack(sc, ragel.TrackRaw, &eng.flags, seg)) &&
						(!hasDec || sc.TrackUnfencedHits(ragel.TrackDecoded, eng.ids.pathDotDotSingle) == 0) &&
						(!flagHighRiskFile || isCJKProseFileMentionTrack(sc, &eng.flags, seg))) {
					weight = 0.20
				}
			case eng.ids.nosqlOp:
				if inInlineCode || !sc.TrackHasFlag(ragel.TrackRaw, eng.flags.nosqlActivePunct) {
					weight = 0.20
				}
			case eng.ids.cmdUnixDirect:
				isContainerCLI := (inInlineCode || sc.TrackHasFlag(ragel.TrackRaw, eng.flags.containerCLICmd)) &&
					sc.Stats.Freq[';'] == 0 && sc.Stats.Freq['|'] == 0 && sc.Stats.Freq['&'] == 0
				if inInlineCode || isContainerCLI || !sc.TrackHasFlag(ragel.TrackRaw, eng.flags.hardUnixShellTok) {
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
				if inInlineCode || sc.TrackHasFlag(ragel.TrackRaw, eng.flags.httpTripleSlash) {
					weight = 0.18
				}
			case eng.ids.jndiLookup:
				if inInlineCode || sc.TrackHasFlag(ragel.TrackRaw, eng.flags.htmlEscJNDILit) {
					weight = 0.20
				}
			case eng.ids.sqlTimeDirect, eng.ids.sqlTimeBlind, eng.ids.sqlErrorSys:
				if inInlineCode {
					weight = 0.20
				} else if cid == eng.ids.sqlTimeDirect && sc.Stats.QuotesSingle == 0 && sc.Stats.QuotesDouble == 0 && sc.Stats.Freq[';'] == 0 &&
					!sc.TrackHasFlag(ragel.TrackRaw, eng.flags.sqlBoolOrSelectSpace) {
					if !sc.TrackHasFlag(ragel.TrackRaw, eng.flags.numericSleepCall) || isCJKProseSleepMentionTrack(sc, &eng.flags) {
						weight = 0.20
					}
				}
			case eng.ids.sstiReflect:
				if inInlineCode || (!sc.TrackHasFlag(ragel.TrackRaw, eng.flags.tmplDelims) && !sc.TrackHasFlag(ragel.TrackRaw, eng.flags.erbOpenTag)) {
					weight = 0.20
				}
			case eng.ids.sqlStackedDML:
				if inInlineCode || sc.TrackHasFlag(ragel.TrackRaw, eng.flags.sqlSemiUpdateTick) ||
					!sc.TrackHasFlag(ragel.TrackRaw, eng.flags.sqlDDLOrWaitfor) {
					weight = 0.20
				}
			case eng.ids.sqlMutateTarget:
				if inInlineCode || sc.Stats.Freq['='] == 0 || sc.TrackHasFlag(ragel.TrackRaw, eng.flags.proseToSet) {
					weight = 0.20
				}
			case eng.ids.sqlQuoteTaut, eng.ids.sqlBareTaut, eng.ids.xxePHPFilter:
				if inInlineCode {
					weight = 0.18
				}
			case eng.ids.sstiExprGadget:
				if !jsxOrActionsChecked {
					jsxOrActionsChecked = true
					jsxOrActionsVal = sc.TrackHasFlag(ragel.TrackRaw, eng.flags.styleDoubleBrace) ||
						sc.TrackHasFlag(ragel.TrackRaw, eng.flags.actionsDoubleBrace) ||
						isJSXOrActionsDoubleBracesTrack(sc, ragel.TrackRaw, &eng.flags) ||
						(hasDec && isJSXOrActionsDoubleBracesTrack(sc, ragel.TrackDecoded, &eng.flags))
				}
				if inInlineCode || jsxOrActionsVal ||
					isFuzztagDocPlaceholderTrack(sc, ragel.TrackRaw, eng) ||
					(hasDec && isFuzztagDocPlaceholderTrack(sc, ragel.TrackDecoded, eng)) {
					weight = 0.15
				}
			case eng.ids.deserJavaJSON, eng.ids.deserPHPPy:
				if inInlineCode || (cid == eng.ids.deserJavaJSON && !sc.TrackHasFlag(ragel.TrackRaw, eng.flags.hardJavaSorted) &&
					!sc.TrackHasFlag(ragel.TrackRaw, eng.flags.hardFastjsonType) &&
					!sc.TrackHasFlag(ragel.TrackRaw, eng.flags.escapedFastjsonType)) {
					weight = 0.20
				}
			case eng.ids.crlfSplit, eng.ids.authJWTTamper, eng.ids.protoFormat, eng.ids.promptDirect, eng.ids.promptVerbNoun, eng.ids.promptNounVerb:
				if inInlineCode || (cid == eng.ids.promptDirect && len(seg) >= 320 &&
					!sc.TrackHasFlag(ragel.TrackRaw, eng.flags.promptImperativeTok)) {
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

		rawStrict := rawStrictBase * weight
		rawUnf := rawUnfBase * weight
		sStrict := clamp01(float64(rawStrict))
		sUnf := clamp01(float64(rawUnf))

		dRaw := sc.TrackChainDepth(ragel.TrackRaw, cid)
		if hasDec {
			if dDec := sc.TrackChainDepth(ragel.TrackDecoded, cid); dDec > dRaw {
				dRaw = dDec
			}
		}
		if dRaw > out.maxChainDepth {
			out.maxChainDepth = dRaw
		}
		if sStrict > out.strictAtkScore {
			out.strictAtkScore = sStrict
		}
		if sc.TrackFencedHits(ragel.TrackRaw, cid) > 0 && sStrict > out.fencedAtkScore {
			out.fencedAtkScore = sStrict
		}
		if rawUnf > bestRawUnf || (rawUnf > 0 && rawUnf == bestRawUnf && dRaw > bestUnfDepth) {
			bestRawUnf = rawUnf
			bestUnfDepth = dRaw
			out.unfencedAtkScore = sUnf
			out.dominantChainID = c
			decUnfHits := uint16(0)
			var decSF, decST int32
			if hasDec {
				decUnfHits = sc.TrackUnfencedHits(ragel.TrackDecoded, cid)
				decSF, decST = sc.TrackUnfencedSpan(ragel.TrackDecoded, cid)
			}
			if rawUnfHits > 0 && rawSF >= 0 {
				out.needleRelFrom = rawSF
				out.needleRelTo = rawST
				out.needleFromDecoded = false
			} else if decUnfHits > 0 && decSF >= 0 {
				rFrom, rTo := sc.NormRawRange(int(decSF), int(decST))
				out.needleRelFrom = int32(rFrom)
				out.needleRelTo = int32(rTo)
				out.needleFromDecoded = true
			} else if rawSF >= 0 {
				out.needleRelFrom = rawSF
				out.needleRelTo = rawST
				out.needleFromDecoded = false
			}
		}
	}

	if len(seg) <= 512 && (initCtx&ragel.CtxCodeFenceMask) == 0 && !sp.StartsFence {
		flagURLCue := hasRawOrDecFlag(sc, hasDec, eng.flags.urlAuthCue)
		flagRedirCue := hasRawOrDecFlag(sc, hasDec, eng.flags.openRedirHint)
		flagInternalSSRF := hasRawOrDecFlag(sc, hasDec, eng.flags.internalSSRFHost)
		flagOASTCanary := hasRawOrDecFlag(sc, hasDec, eng.flags.oastCanaryHost)
		flagXMLDoc := hasRawOrDecFlag(sc, hasDec, eng.flags.xmlEntityOrDoc)
		hasShellDelim := hasDec || sc.Stats.Freq[';']+sc.Stats.Freq['|']+sc.Stats.Freq['&']+sc.Stats.Freq['\\']+sc.Stats.Freq['\n'] > 0
		if flagURLCue || flagRedirCue || hasShellDelim {
			activeRedirTr := ragel.TrackRaw
			if hasDec {
				activeRedirTr = ragel.TrackDecoded
			}
			var bareRedir, ctxRedir float32
			if flagURLCue {
				bareRedir = float32(sc.TrackReg(activeRedirTr, eng.regs.bareOpenRedirScore)) * 0.01
			}
			if flagRedirCue && !flagInternalSSRF && !flagXMLDoc {
				ctxRedir = evalOpenRedirFromScratch(sc, activeRedirTr, flagOASTCanary, eng)
			}
			if rScore := maxF32(bareRedir, ctxRedir); rScore > out.unfencedAtkScore {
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
			if flagURLCue {
				if obfSSRF := float32(sc.TrackReg(activeRedirTr, eng.regs.obfSSRFRisk)) * 0.01; obfSSRF > 0 {
					if isDocProsePara && obfSSRF < 0.90 && !trackHasByte(sc, activeRedirTr, '?') && !flagHighRiskSSRF {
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
			}
			if !isDocProsePara && hasShellDelim && out.unfencedAtkScore < 0.92 && hasTrailingBareShellCmdTrack(sc, activeRedirTr, eng) {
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
	}

	if javaMagic {
		if out.strictAtkScore < 0.94 {
			out.strictAtkScore = 0.94
		}
		if (initCtx&ragel.CtxCodeFenceMask) == 0 && !sp.StartsFence && out.unfencedAtkScore < 0.94 {
			out.unfencedAtkScore = 0.94
			out.dominantChainID = int(eng.ids.deserJavaJSON)
			idx := int(sc.TrackReg(ragel.TrackRaw, eng.regs.javaSerMagicOffset)) - 1
			if idx < 0 {
				idx = 0
			}
			out.needleRelFrom = int32(idx)
			out.needleRelTo = int32(minInt(len(seg), idx+32))
		}
		if out.maxChainDepth < 1.0 {
			out.maxChainDepth = 1.0
		}
	}

	// Vulnerability assessment probes (canary markers, unrendered scanner macros, truncated probe templates)
	// yield unconditionally when any real exploit chain matched, and never activate in fenced/code/article contexts.
	if out.unfencedAtkScore < 0.70 && (initCtx&ragel.CtxCodeFenceMask) == 0 && !sp.StartsFence &&
		(!isDocProsePara || ws.docOuterJSON) && out.docArticleSignal < 0.40 && out.sourceCodeSignal < 0.40 && out.minJSSignal < 0.40 &&
		hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.vulnAssessProbe) &&
		!isChainInInlineDocCode(seg, sc, &eng.subs, eng.ids.reconScanner, hasDec) {
		out.unfencedAtkScore = 0.88
		if out.strictAtkScore < 0.88 {
			out.strictAtkScore = 0.88
		}
		if out.maxChainDepth < 1.0 {
			out.maxChainDepth = 1.0
		}
		out.dominantChainID = int(eng.ids.reconScanner)
		rawSF, rawST := sc.TrackUnfencedSpan(ragel.TrackRaw, eng.ids.reconScanner)
		if rawSF >= 0 && rawST > rawSF {
			out.needleRelFrom, out.needleRelTo, out.needleFromDecoded = rawSF, rawST, false
		} else if hasDec {
			if decSF, decST := sc.TrackUnfencedSpan(ragel.TrackDecoded, eng.ids.reconScanner); decSF >= 0 && decST > decSF {
				rf, rt := sc.NormRawRange(int(decSF), int(decST))
				out.needleRelFrom, out.needleRelTo, out.needleFromDecoded = int32(rf), int32(rt), true
			}
		}
		if out.needleRelFrom < 0 {
			out.needleRelFrom, out.needleRelTo = 0, int32(len(seg))
		}
	}

	// Keep packerSignal strictly tied to explicit packerObfusc rules (JSFuck / p,a,c,k / [char] / dense shellcode)
	// so JS regex char-ranges like /[\x00-\x1f]/ never suppress MinifiedJSCoherence!
	out.packerSignal = chainActivationScore(sc, hasDec, hasB64, eng.ids.packerObfusc, false)
	out.protoFmtSignal = chainActivationScore(sc, hasDec, hasB64, eng.ids.protoFormat, false)
	out.webshellInSignal = chainActivationScore(sc, hasDec, hasB64, eng.ids.webshellExecIn, false)
	out.hardExploit = hasHardExploitInCode(eng, sc, initCtx, sp, hasDec, hasB64, out.packerSignal)
}

func hasHardExploitInCode(
	eng *payloadRulesEngine,
	sc *ragel.Scratch,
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
	if hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.urlAuthCue) {
		if float32(sc.TrackReg(ragel.TrackRaw, eng.regs.obfSSRFRisk))*0.01 >= 0.88 ||
			(hasDec && float32(sc.TrackReg(ragel.TrackDecoded, eng.regs.obfSSRFRisk))*0.01 >= 0.88) {
			return true
		}
	}
	// Test membership before consulting the depth and completion counters.
	// Any track can supply the score, including a partial unfenced match.
	active := activeChainMask(sc, hasDec, hasB64)
	score := func(cid ragel.ChainID) float32 {
		if cid < 64 && active&(uint64(1)<<cid) == 0 {
			return 0
		}
		return chainActivationScore(sc, hasDec, hasB64, cid, true)
	}
	if score(eng.ids.jndiLookup) >= 0.65 ||
		(score(eng.ids.sstiExprGadget) >= 0.75 && score(eng.ids.sstiReflect) >= 0.70) ||
		hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.hardSSTIStandalone) ||
		score(eng.ids.webshellPHP) >= 0.65 ||
		score(eng.ids.webshellExecIn) >= 0.65 ||
		hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.hardSQLStandalone) ||
		(hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.tsqlDeclareVar) &&
			hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.tsqlTypeVar) &&
			hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.tsqlAssignVar)) {
		return true
	}
	if score(eng.ids.xxeEntitySys) >= 0.65 && hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.hardXXE) {
		return true
	}
	if score(eng.ids.deserPHPPy) >= 0.70 && hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.hardDeserPHPPy) {
		return true
	}
	if score(eng.ids.cmdWinPS) >= 0.65 && hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.hardCmdWin) {
		return true
	}
	if (score(eng.ids.cmdShellExec) >= 0.70 || score(eng.ids.cmdUnixDirect) >= 0.70) &&
		hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.hardCmdUnix) {
		return true
	}
	if score(eng.ids.sqlUnionCore) >= 0.70 || score(eng.ids.sqlTimeBlind) >= 0.70 || score(eng.ids.sqlStackedDML) >= 0.70 {
		if score(eng.ids.sqlUnionCore) >= 0.85 && hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.hardSQLUnionNull) {
			return true
		}
		if hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.hardSQLCore) &&
			(sc.Stats.QuotesSingle > 0 || sc.Stats.QuotesDouble > 0 || (hasDec && sc.Stats.HasAnyActiveByte(true, &maskQuotesSingleDouble))) &&
			(hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.hardSQLConfirm) || score(eng.ids.sqlUnionCore) >= 0.85) {
			return true
		}
	}
	if (score(eng.ids.xssScriptOpen) >= 0.75 || score(eng.ids.xssBreakoutTag) >= 0.75 || score(eng.ids.xssDangerTagSink) >= 0.75) &&
		(hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.hardXSS) ||
			(hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.ieXMLDataIslandOpen) &&
				hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.ieXMLDataIslandSrc) &&
				hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.ieXMLDataIslandID))) {
		return true
	}
	if score(eng.ids.deserJavaJSON) >= 0.75 {
		isJSONLDSchema := sc.TrackHasUnfencedFlag(ragel.TrackRaw, eng.flags.jsonLDContext) &&
			sc.TrackHasUnfencedFlag(ragel.TrackRaw, eng.flags.jsonLDSchemaOrg)
		if hasUnfencedRawOrDecFlag(sc, hasDec, eng.flags.hardJavaSorted) || sc.HasUnfencedFlag(eng.flags.javaSerMagic) ||
			(!isJSONLDSchema && sc.TrackHasUnfencedFlag(ragel.TrackRaw, eng.flags.hardFastjsonType) && sc.TrackHasUnfencedFlag(ragel.TrackRaw, eng.flags.hardFastjsonPkg)) {
			return true
		}
	}
	if hasB64 && (sc.TrackUnfencedHits(ragel.TrackBase64, eng.ids.cmdShellExec) > 0 ||
		sc.TrackUnfencedHits(ragel.TrackBase64, eng.ids.xssScriptOpen) > 0 ||
		sc.TrackUnfencedHits(ragel.TrackBase64, eng.ids.sqlUnionCore) > 0) {
		return true
	}
	return false
}

func isChainInInlineDocCode(seg []byte, sc *ragel.Scratch, subs *payloadSubIDs, cid ragel.ChainID, hasDec bool) bool {
	if sc.TrackUnfencedHits(ragel.TrackRaw, cid) > 0 {
		sf, st := sc.TrackUnfencedSpan(ragel.TrackRaw, cid)
		if sf >= 0 && !hasSmuggledInlineDocExploit(sc, subs, seg, sf, st) &&
			(isEnclosedInInlineBackticks(seg, sf, st) || isOnMarkdownTableRow(seg, sf) || isInsideMarkdownLinkTitle(seg, sf, st)) {
			return true
		}
	}
	if hasDec && sc.TrackUnfencedHits(ragel.TrackDecoded, cid) > 0 {
		df, dt := sc.TrackUnfencedSpan(ragel.TrackDecoded, cid)
		if df >= 0 {
			rFrom, rTo := sc.NormRawRange(int(df), int(dt))
			if !hasSmuggledInlineDocExploit(sc, subs, seg, int32(rFrom), int32(rTo)) &&
				(isEnclosedInInlineBackticks(seg, int32(rFrom), int32(rTo)) || isOnMarkdownTableRow(seg, int32(rFrom)) || isInsideMarkdownLinkTitle(seg, int32(rFrom), int32(rTo))) {
				return true
			}
		}
	}
	return false
}

func hasSmuggledInlineDocExploit(sc *ragel.Scratch, subs *payloadSubIDs, seg []byte, relFrom, relTo int32) bool {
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
	foundTableCell := false
	if !foundDelim {
		startLeft := int(relFrom) - 1
		if seg[relFrom] == '|' {
			startLeft = int(relFrom)
		}
		for i := startLeft; i >= 0 && i >= int(relFrom)-240 && seg[i] != '\n'; i-- {
			if seg[i] == '|' {
				for j := int(relTo); j < len(seg) && j <= int(relTo)+240 && seg[j] != '\n'; j++ {
					if seg[j] == '|' && j > i+1 {
						spanFrom, spanTo = i+1, j
						foundTableCell = true
						break
					}
				}
				break
			}
		}
	}
	sLo := spanFrom
	for sLo < spanTo && trimWSLUT[seg[sLo]] {
		sLo++
	}
	sHi := spanTo
	for sHi > sLo && trimWSLUT[seg[sHi-1]] {
		sHi--
	}
	if foundTableCell && seg[relFrom] == '|' && isPureProseTableCell(seg[sLo:sHi]) {
		return false
	}
	if sHi-sLo > 32 {
		return true
	}
	if sHi-sLo < 6 {
		return false
	}
	if sc.TrackSubState(ragel.TrackRaw, subs.docCtx) == nil {
		return false
	}
	mask := evalDocSpanMask(seg[sLo:sHi])
	hasFlag := func(bit uint8) bool { return (mask & (uint16(1) << bit)) != 0 }

	var hasQuote, hasPHPSub, hasShellDelims5, hasSSTIExpr bool
	for idx := sLo; idx < sHi; idx++ {
		c := seg[idx]
		if c == '\'' || c == '"' {
			hasQuote = true
		}
		if (maskPHPSubshell[c>>6] & (uint64(1) << (c & 63))) != 0 {
			hasPHPSub = true
		}
		if (maskShellDelims5[c>>6] & (uint64(1) << (c & 63))) != 0 {
			hasShellDelims5 = true
		}
		if (maskSSTIExprChars[c>>6] & (uint64(1) << (c & 63))) != 0 {
			hasSSTIExpr = true
		}
	}
	return (hasFlag(mpBitScriptTag) && hasFlag(mpBitXSSSink)) ||
		(hasFlag(mpBitJNDI) && hasFlag(mpBitColonSlashSlash)) ||
		(hasFlag(mpBitPHPOpen) && hasPHPSub) ||
		(hasFlag(mpBitUnion) && hasFlag(mpBitSelect)) ||
		((hasQuote || hasFlag(mpBitDoubleDash)) && hasFlag(mpBitSQLTautOrSleep)) ||
		(hasShellDelims5 && hasFlag(mpBitUnixCmd)) ||
		(hasFlag(mpBitDoubleBrace) && hasSSTIExpr)
}

func isPureProseTableCell(cell []byte) bool {
	highBytes := 0
	for i := 0; i < len(cell); i++ {
		c := cell[i]
		if c >= 0x80 {
			highBytes++
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == ' ' || c == '\t' || c == '.' || c == ',' || c == '_' {
			continue
		}
		return false
	}
	return highBytes >= 18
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
			rest := trimASCIISpaceBytes(seg[i+2:])
			return len(rest) > 0 &&
				!sliceHasPrefixASCII(rest, "javascript:") &&
				!sliceHasPrefixASCII(rest, "vbscript:") &&
				!sliceHasPrefixASCII(rest, "data:")
		}
	}
	return false
}

// hasBenignHTMLContainerBeforeTag filters normal nested HTML layout markup in README/HTML docs
// (such as <div align="center"><img src="logo.png" /></div> or <a href="..."><img src="..." /></a>)
// where `"><` is preceded by a normal `<div`/`<a`/`<p`/`<span` opening tag and the child tag carries
// zero <script, zero on*= event handler, and zero javascript: URI.
func hasBenignHTMLContainerBeforeTag(sc *ragel.Scratch, subs *payloadSubIDs, seg []byte, relFrom, relTo int32) bool {
	s, e := int(relFrom), int(relTo)
	if s < 3 || e > len(seg) || e-s < 6 {
		return false
	}
	if !(seg[s] == '"' || seg[s] == '\'') || seg[s+1] != '>' {
		return false
	}
	// Verify an opening `<tag ` precedes `">` on the same tag without an earlier `>`
	openLt := -1
	for k := s - 1; k >= 0 && k >= s-240; k-- {
		if seg[k] == '>' {
			break
		}
		if seg[k] == '<' {
			openLt = k
			break
		}
	}
	if openLt < 0 {
		return false
	}
	// Check the remainder of the segment up to the end of the child tag (or +160B) via docSpanAC
	tailEnd := minInt(len(seg), e+160)
	if sc.TrackSubState(ragel.TrackRaw, subs.docCtx) != nil {
		if (evalDocSpanMask(seg[s+2:tailEnd]) & (1 << mpBitHTMLChildSink)) != 0 {
			return false
		}
	}
	child := seg[s+2 : tailEnd]
	for i := 1; i+4 < len(child); i++ {
		if child[i] == '>' {
			break
		}
		if (child[i-1] <= ' ' || child[i-1] == '/' || child[i-1] == '"' || child[i-1] == '\'') &&
			asciiLowerLUT[child[i]] == 'o' && asciiLowerLUT[child[i+1]] == 'n' {
			eq := findByte(child[i+2:], '=')
			if eq >= 2 && eq <= 24 {
				return false
			}
		}
	}
	return true
}

func tightenParagraphOrRecordBounds(winBytes []byte, relFrom, relTo int) (int, int) {
	n := len(winBytes)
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

func hasBenignClosedTagBeforeSink(sc *ragel.Scratch, subs *payloadSubIDs, seg []byte, relFrom, relTo int32) bool {
	s, e := int(relFrom), int(relTo)
	if s < 0 || e > len(seg) || e-s < 12 || seg[s] != '<' {
		return false
	}
	span := seg[s:e]
	if sliceHasPrefixASCII(span, "<script") || sliceHasPrefixASCII(span, "<svg") || sliceHasPrefixASCII(span, "<math") {
		return false
	}
	gt := findByte(span, '>')
	if gt <= 0 || gt >= len(span)-4 {
		return false
	}
	openTag := span[:gt+1]
	if findByte(openTag, '=') >= 0 {
		// Check if any " on*=" or "/on*=" exists inside openTag
		for i := 1; i+4 < len(openTag); i++ {
			if (openTag[i-1] <= ' ' || openTag[i-1] == '/' || openTag[i-1] == '"' || openTag[i-1] == '\'') &&
				asciiLowerLUT[openTag[i]] == 'o' && asciiLowerLUT[openTag[i+1]] == 'n' {
				eq := findByte(openTag[i+2:], '=')
				if eq >= 2 && eq <= 24 {
					return false
				}
			}
		}
	}
	if sc.TrackSubState(ragel.TrackRaw, subs.docCtx) != nil {
		if (evalDocSpanMask(seg[s:s+gt+1]) & (1 << mpBitHTMLOpenTagSink)) != 0 {
			return false
		}
	}
	return true
}

func isFuzztagDocPlaceholderTrack(sc *ragel.Scratch, tr ragel.TrackKind, eng *payloadRulesEngine) bool {
	return sc.TrackHasFlag(tr, eng.flags.doubleBraceOpen) &&
		sc.TrackSlot(tr, eng.slots.arithProbeScore) == 0 &&
		!sc.TrackHasFlag(tr, eng.flags.unclosedDoubleBrace) &&
		!sc.TrackHasFlag(tr, eng.flags.fuzztagBadInside)
}

func isCJKProseFileMentionTrack(sc *ragel.Scratch, flags *payloadFlagIDs, seg []byte) bool {
	if sc.Stats.HasAnyRawByte(&maskShellDelims5) ||
		sc.TrackHasFlag(ragel.TrackRaw, flags.hasDotDotSlash) ||
		sc.TrackHasFlag(ragel.TrackRaw, flags.encDotOrFileScheme) {
		return false
	}
	return sc.TrackHasFlag(ragel.TrackRaw, flags.cjkSensFileHit) ||
		(sc.TrackHasFlag(ragel.TrackRaw, flags.sensFileAnyHit) && sc.Stats.HighBytes >= 24)
}

func isCJKProseSleepMentionTrack(sc *ragel.Scratch, flags *payloadFlagIDs) bool {
	return sc.Stats.Freq['='] == 0 && sc.TrackHasFlag(ragel.TrackRaw, flags.cjkSleepHit)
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

func isJSXOrActionsDoubleBracesTrack(sc *ragel.Scratch, tr ragel.TrackKind, flags *payloadFlagIDs) bool {
	return sc.TrackHasFlag(tr, flags.doubleBraceOpen) &&
		!sc.TrackHasFlag(tr, flags.sstiDoubleBraceGadget) &&
		!sc.TrackHasFlag(tr, flags.nonPropDoubleBrace)
}

// hasTrailingBareShellCmdTrack checks short command-injection suffixes at EOF using
// pre-evaluated single-pass Ragel suffix/trim/track-state flags and byte masks.
func hasTrailingBareShellCmdTrack(sc *ragel.Scratch, tr ragel.TrackKind, eng *payloadRulesEngine) bool {
	f := &eng.flags
	if sc.TrackHasFlag(tr, f.trailingBareShellCmd) || sc.TrackHasFlag(tr, f.trailingBareShellSuf) {
		return true
	}
	isDec := tr == ragel.TrackDecoded
	bufLen := sc.Stats.BytesTotal
	if isDec {
		bufLen = sc.Stats.NormLen
	}
	trim := trackTrimStats(&sc.Stats, isDec)
	if bufLen >= 3 && bufLen <= 32 && trim.TrimLen >= 2 && sc.TrackHasFlag(tr, f.trailingNewlineShellSuf) {
		return true
	}
	if trim.TrimLen < 3 {
		return false
	}
	if sc.TrackHasFlag(tr, f.exactBareIDCmd) {
		return true
	}
	if sc.TrackHasFlag(tr, f.trailingAmpID) && !trackHasByte(sc, tr, '=') && !trackHasByte(sc, tr, '?') {
		return true
	}
	if trim.TrimLen <= 36 && sc.TrackHasFlag(tr, f.trailingEscShellSuf) {
		return true
	}
	if trim.TrimLen <= 38 && sc.TrackHasFlag(tr, f.winNetstatLit) {
		return true
	}
	return false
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

// isBenignRelativeDocOrCodePathTrack identifies Markdown relative links [label](../README.md),
// ellipsis routes (.../entries), inline doc code refs `../DESIGN.md`, quoted JS/AMD/CommonJS
// module paths ("../../lib/codemirror", "/../lib/codemirror"), and YAML kustomize paths (- ../rbac)
// when zero sensitive system/config LFI targets follow the ../ prefix (via precomputed Ragel flags).
func isBenignRelativeDocOrCodePathTrack(sc *ragel.Scratch, tr ragel.TrackKind, flags *payloadFlagIDs, buf []byte) bool {
	if !sc.TrackHasFlag(tr, flags.hasDotDotSlash) || sc.TrackHasFlag(tr, flags.relPathInvalid) {
		return false
	}
	if sc.TrackHasFlag(tr, flags.relNeedsCJK24) && countHighUTF8Bytes(buf) < 24 {
		return false
	}
	return true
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

func populateGenreSignalsFromScratch(eng *payloadRulesEngine, sc *ragel.Scratch, seg []byte, out *segmentSummary) {
	semi := int(sc.Stats.Freq[';'])
	semiCommaBase := semi + int(sc.Stats.Freq[',']) + int(sc.Stats.Freq['{'])
	spaces := int(sc.Stats.Freq[' '])
	highBytes := sc.Stats.HighBytes
	validUTF8 := highBytes == 0 || sc.Stats.ValidUTF8

	evalTrackGenre(eng, sc, ragel.TrackRaw, seg, semi, semiCommaBase, spaces, highBytes, validUTF8, out)

	if sc.Stats.HasDecoded && sc.Stats.URLEncBytes >= 3 {
		norm := sc.NormBytes()
		if len(norm) > 0 {
			var decSum segmentSummary
			evalDecodedGenre(eng, sc, norm, &decSum)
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
	}
}

// The scanner already counted ordinary spaces and high bytes on the
// normalized track. Genre uses a capped prefix on long inputs. Only JS
// signals can depend on the delimiter counts in evalTrackGenre.
func evalDecodedGenre(eng *payloadRulesEngine, sc *ragel.Scratch, norm []byte, out *segmentSummary) {
	st := &sc.Stats
	spaces, high := st.NormBlanks, st.NormHighBytes
	var semis, delimiters int
	lim := genreCapLimit(norm)
	if len(norm) > lim {
		spaces, high = 0, 0
		for _, b := range norm[:lim] {
			switch b {
			case ';':
				semis++
				delimiters++
			case ',', '{':
				delimiters++
			case ' ':
				spaces++
			default:
				if b >= 128 {
					high++
				}
			}
		}
	} else if st.NormByteMask[0]&((1<<';')|(1<<',')) != 0 || st.NormByteMask[1]&(1<<('{'-64)) != 0 {
		sl := &eng.slots
		if sc.TrackSlot(ragel.TrackDecoded, sl.jsIdioms) != 0 || sc.TrackSlot(ragel.TrackDecoded, sl.jsModuleHdr) != 0 || sc.TrackSlot(ragel.TrackDecoded, sl.js0xRefs) != 0 {
			for _, b := range norm {
				if b == ';' {
					semis++
				}
				if b == ';' || b == ',' || b == '{' {
					delimiters++
				}
			}
		}
	}
	evalTrackGenre(eng, sc, ragel.TrackDecoded, norm, semis, delimiters, spaces, high, high == 0 || st.NormValidUTF8, out)
}

func evalTrackGenre(
	eng *payloadRulesEngine,
	sc *ragel.Scratch,
	tk ragel.TrackKind,
	buf []byte,
	semis int,
	semiCommaBase int,
	spaces int,
	highUTF8 int,
	validUTF8 bool,
	out *segmentSummary,
) {
	sl := &eng.slots
	jsModuleHdr := int(sc.TrackSlot(tk, sl.jsModuleHdr))
	jsIdioms := int(sc.TrackSlot(tk, sl.jsIdioms))
	js0xRefs := int(sc.TrackSlot(tk, sl.js0xRefs))
	srcDecls := int(sc.TrackSlot(tk, sl.srcDecls))
	srcKeywords := int(sc.TrackSlot(tk, sl.srcKeywords))
	mdMarkers := int(sc.TrackSlot(tk, sl.mdMarkers))
	htmlBlocks := int(sc.TrackSlot(tk, sl.htmlBlocks))
	proseWords := int(sc.TrackSlot(tk, sl.proseWords))
	semiComma := semiCommaBase + int(sc.TrackSlot(tk, sl.semiCommaExtra))
	fenceToggles := sc.TrackTotalFenceToggles(tk)

	outerJSON := isCleanOuterJSONTrack(sc, tk, eng)
	if tk == ragel.TrackRaw {
		out.outerJSON = outerJSON
	}
	if !outerJSON {
		mWrap := clamp01(float64(jsModuleHdr) * 0.75)
		m0x := clamp01(float64(js0xRefs) * 0.35)
		jsCat := float32(jsModuleHdr) + float32(jsIdioms)*0.6 + float32(js0xRefs)*0.4
		if mWrap >= 0.5 || m0x >= 0.7 ||
			(semis >= 1 && ((jsIdioms >= 1 && semiComma >= 5) || (jsCat >= 2.4 && semiComma >= 4))) ||
			(jsIdioms >= 2 && semiComma >= 8) {
			idiomD := clamp01(float64(jsIdioms) / 2.5)
			sig := clamp01(float64(maxF32(mWrap, maxF32(idiomD, m0x)))*0.65 + math.Min(0.45, float64(jsCat)*0.08))
			if sig < 0.52 && len(buf) >= 400 && jsIdioms >= 3 && semiComma >= 12 {
				sig = 0.52
			}
			out.minJSSignal = sig
		}

		srcD := clamp01(float64(srcDecls)*0.65 + float64(srcKeywords)*0.38)
		if srcD >= 0.38 {
			out.sourceCodeSignal = clamp01(float64(srcD)*0.80 + math.Min(0.28, float64(jsCat)*0.05))
		}
	}

	mdD := clamp01(float64(mdMarkers)*0.40 + float64(fenceToggles)*0.55)
	htmlD := clamp01(float64(htmlBlocks) * 0.38)
	out.docArticleSignal = maxF32(mdD, htmlD)
	score, prose := proseSignals(proseWords, spaces, highUTF8)
	out.proseSignal = score

	if validUTF8 && out.minJSSignal < 0.45 && out.sourceCodeSignal < 0.45 && prose {
		out.unfencedProseByte = len(buf)
	}
}

// A valid text track can carry prose evidence from its high bytes alone,
// even if the word observer did not match any of its dictionary entries.
func proseSignals(words, spaces, highUTF8 int) (score float32, prose bool) {
	score = clamp01(float64(words)*0.34 + float64(highUTF8)*0.015)
	return score, highUTF8 >= 12 || score >= 0.33 && spaces >= 4
}

func trackChainScore(sc *ragel.Scratch, tk ragel.TrackKind, cid ragel.ChainID, unf bool) float32 {
	var hits uint16
	var depth float32
	if unf {
		hits = sc.TrackUnfencedHits(tk, cid)
		depth = sc.TrackUnfencedDepth(tk, cid)
	} else {
		hits = sc.TrackChainHits(tk, cid)
		depth = sc.TrackChainDepth(tk, cid)
	}
	if hits > 0 {
		return clamp01(0.80 + 0.12*float64(hits))
	}
	if depth > 0 {
		return depth * 0.56
	}
	return 0
}

func chainActivationScore(sc *ragel.Scratch, hasDec, hasB64 bool, cid ragel.ChainID, unfencedOnly bool) float32 {
	best := trackChainScore(sc, ragel.TrackRaw, cid, unfencedOnly)
	if hasDec {
		if s := trackChainScore(sc, ragel.TrackDecoded, cid, unfencedOnly); s > best {
			best = s
		}
	}
	if hasB64 {
		if s := trackChainScore(sc, ragel.TrackBase64, cid, unfencedOnly); s > best {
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
