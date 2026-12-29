package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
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
	if len(seg) == 0 {
		*out = segmentSummary{span: sp, docOuterJSON: ws != nil && ws.docOuterJSON, dominantChainID: -1, needleRelFrom: -1, needleRelTo: -1}
		return 0
	}
	ws.cv.syncFromStats(&ws.sc.Stats)
	in := eng.chainInput(&ws.sc.Stats, ws.sc.Actions())
	ops, q := in.prepareSummary(len(seg), sp, initCtx, ws.docOuterJSON, out)
	if !out.zeroChainHits {
		var extra documentAnswers
		if !q.empty() {
			extra = documentContext(eng, ws.sc, seg, q)
		}
		in.finishSummary(len(seg), initCtx, ws.sc.Coordinates(), extra, out)
	}
	return ops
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
	return summaryOptions(eng.subs, n)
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

// These positional checks are the remaining document-only spelling
// dependencies. They are never entered for an empty set of questions.
func documentContext(eng *payloadRulesEngine, sc *ragel.Scratch, seg []byte, q documentQuestions) (a documentAnswers) {
	if q.entity {
		lo, _ := sc.TrackUnfencedSpan(ragel.TrackRaw, eng.ids.cmdShellExec)
		a.entity = isPrecededByHTMLEntitySemicolon(seg, lo)
	}
	if q.tag {
		lo, hi := sc.TrackUnfencedSpan(ragel.TrackRaw, eng.ids.xssDangerTagSink)
		a.tag = hasBenignClosedTagBeforeSink(sc, &eng.subs, seg, lo, hi)
	}
	if q.container {
		lo, hi := sc.TrackUnfencedSpan(ragel.TrackRaw, eng.ids.xssBreakoutTag)
		a.container = hasBenignHTMLContainerBeforeTag(sc, &eng.subs, seg, lo, hi)
	}
	for mask := q.inline; mask != 0; mask &= mask - 1 {
		id := ragel.ChainID(bits.TrailingZeros64(mask))
		if isChainInInlineDocCode(seg, sc, &eng.subs, id, sc.Stats.HasDecoded) {
			a.inline |= 1 << id
		}
	}
	if q.recon {
		a.recon = isChainInInlineDocCode(seg, sc, &eng.subs, eng.ids.reconScanner, sc.Stats.HasDecoded)
	}
	return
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
	wideSpan := relTo-relFrom > 256 || (relTo-relFrom > 80 && vecplan.WindowRuns().Contains(winBytes[relFrom:relTo]))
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
