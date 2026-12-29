package secvec

import (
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
	DominantGenre       string           `json:"dominant_genre"` // "attack" | "minified_js" | "source_code" | "tech_article" | "structured" | "prose" | "unknown"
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

// AnalyzeDocument returns the aggregate embedding and up to DefaultTopNFindings
// localized findings from one compiled field. A failed projection reports
// "unknown" and an unavailable vector. Use AnalyzeDocumentChecked to get the error.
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
	return payloadVector(raw, profile)
}

func finalizeSingleSegmentGenre(v2 *PVec2x, sum *segmentSummary, profile SensitivityProfile) (float32, string) {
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
	return effAtk, genre
}

// AnalyzeDocumentWithProjection returns a source-based report and the
// embedding of its selected document spelling. The latter keeps the measured
// distribution of the selected view (the original document model input).
// Both views come from one field. Byte offsets always refer to the source.
func AnalyzeDocumentWithProjection(raw []byte, profile SensitivityProfile, topN int) (report DocumentReport, selected PVec2x, err error) {
	report, err = projectDocument(raw, profile, documentRequest{limit: topN, findings: true, selected: &selected})
	if err != nil {
		selected = PVec2x{}
	}
	return
}

// AnalyzeDocumentChecked reports an incomplete projection explicitly. A
// non-positive limit selects the default number of findings.
func AnalyzeDocumentChecked(raw []byte, profile SensitivityProfile, topN int) (DocumentReport, error) {
	return projectDocument(raw, profile, documentRequest{limit: topN, findings: true})
}

func analyzeDocumentInternal(raw []byte, profile SensitivityProfile, buildFindings bool, topN int) DocumentReport {
	return documentOrUnknown(projectDocument(raw, profile, documentRequest{limit: topN, findings: buildFindings}))
}

func documentOrUnknown(rep DocumentReport, err error) DocumentReport {
	if err != nil {
		rep = DocumentReport{DominantGenre: "unknown"}
		markUnavailable(rep.AggregatedVec[:])
	}
	return rep
}

// Pre-scan masks follow computeBytePresenceMask. The stream itself
// preserves case. Project the exact mask without revisiting the bytes.
func foldPreScanMask(m *[4]uint64) {
	const upper uint64 = 0x3ffffff << ('A' - 64)
	m[1] = m[1]&^upper | (m[1]&upper)<<32
}

func computeBytePresenceMask(b []byte) [4]uint64 {
	var m [4]uint64
	i, n := 0, len(b)
	for ; i+4 <= n; i += 4 {
		c0, c1, c2, c3 := b[i], b[i+1], b[i+2], b[i+3]
		m[c0>>6] |= uint64(1) << (c0 & 63)
		m[c1>>6] |= uint64(1) << (c1 & 63)
		m[c2>>6] |= uint64(1) << (c2 & 63)
		m[c3>>6] |= uint64(1) << (c3 & 63)
	}
	for ; i < n; i++ {
		c := b[i]
		m[c>>6] |= uint64(1) << (c & 63)
	}
	foldPreScanMask(&m)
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

const summaryDecodeBytes = 8192

func summaryStreamOptions(eng *payloadRulesEngine, n int) ragel.StreamOptions {
	opts := summaryOptions(eng.subs, n)
	// Request both document classifiers on the same segment as the chain facts.
	// Content-only consumers of summaryOptions do not subscribe to these.
	opts.SkipSubMachines &^= 1<<eng.subs.regexDef | 1<<eng.subs.configLog
	return opts
}

const shortSummaryLimit = 512

func summaryOptions(subs payloadSubIDs, n int) ragel.StreamOptions {
	skipSubs := (uint64(1) << subs.regexDef) | (uint64(1) << subs.configLog)
	if n > shortSummaryLimit {
		skipSubs |= (uint64(1) << subs.uriRedir) | (uint64(1) << subs.shortShellTail)
	}
	return ragel.StreamOptions{
		EnableInlineDecode:    true,
		MaxDecodeBytes:        summaryDecodeBytes,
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
}

func (e *payloadRulesEngine) chainInput(st *ragel.StreamStats, actions ragel.ActionFacts) chainInput {
	return chainInput{genreInput{st, actions, &e.flags, &e.slots}, &e.ids, &e.regs, e.prog.NumChains()}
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
