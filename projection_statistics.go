package secvec

import (
	"math"

	"github.com/yaklang/minirehs/ragel"
)

// Disjoint from the field decision masks. The flags describe the
// completed raw DFA, including EOF. They never imply a safety decision.
const (
	morphologyBoolLit uint64 = 1 << (32 + iota)
	morphologyPureInt
	morphologyPureFloat
	morphologyPureAlpha
	morphologyCleanIdent
	morphologyStandardUUID
	morphologyPureHex
	morphologyTrailingDotJWT
	morphologyJWTBody
	morphologyApostropheProse
	morphologyStructJSONRich
	morphologyStructJSONBare
	morphologyFormKV
	morphologySingleCleanKV
	morphologyCleanEmail
	morphologyCleanTimestamp
	morphologySchemeHTTP
	morphologyCleanPath
	morphologyDoubleSlash
	morphologySchemeStd6
	morphologyPathLead
)

// All source statistics are numerical. The selected entropy must refer
// to the same raw span as n. No track state is retained by a vector.
type byteStatistics struct {
	stats   *ragel.StreamStats
	form    uint64
	entropy float64
}

// projectByteStats writes the byte statistics shared by every scanned
// field and segment. Its denominators use the selected morphology span
// except for the length coordinate, which also accounts for its document.
func (x byteStatistics) projectByteStats(n, origLen, b64Len int, v2 *PVec2x) {
	st := x.stats
	half := n / 2
	digits, alphas, uppers, lowers, b64Chars := st.Digits, st.Alphas, st.Uppers, st.Lowers, st.B64Chars
	symbols, distinctSyms := st.Symbols, st.DistinctSyms
	caseFlips, alphaAdj, repeatAdj, periodicAdj, tokenSwitches := st.CaseFlips, st.AlphaAdj, st.RepeatAdj, st.PeriodicAdj, st.TokenSwitches
	fn := float64(n)
	v2[DimNumericPurity] = x.computeNumericPurity(n, digits, symbols, alphas)
	v2[DimAlphaIdentPurity] = x.computeAlphaIdentPurity(n, alphas, digits, symbols, st.Spaces)
	v2[DimHashLike] = x.computeHashUUIDLike(digits, alphas)
	v2[DimB64JWTLike] = x.computeB64JWTLike(n, b64Chars, uppers, lowers, digits, caseFlips, b64Len)
	if v2[DimB64JWTLike] >= 0.85 && v2[DimAlphaIdentPurity] > 0.28 {
		v2[DimAlphaIdentPurity] = 0.28
	}
	// Group 1B [8..15]
	if origLen < len(scalarLenLog) {
		v2[DimPayloadLenLog] = scalarLenLog[origLen]
	} else {
		v2[DimPayloadLenLog] = clampScalar01(math.Log1p(float64(origLen)) / math.Log1p(4096.0))
	}
	v2[DimShannonEntropy] = clampScalar01(x.entropy / 8.0)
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

func (x byteStatistics) computeNumericPurity(origLen, digits, symbols, alphas int) float32 {
	if x.stats.RawTrim.TrimLen == 0 {
		return 0
	}
	if x.form&morphologyBoolLit != 0 {
		return 0.80
	}
	if x.form&morphologyPureInt != 0 {
		return 1.0
	}
	if x.form&morphologyPureFloat != 0 {
		return 0.90
	}
	if digits == 0 || alphas > 0 || symbols > 1 {
		return clamp01(0.25 * float64(digits) / float64(origLen))
	}
	return clamp01(0.42 * float64(digits) / float64(origLen))
}

func (x byteStatistics) computeAlphaIdentPurity(origLen, alphas, digits, symbols, spaces int) float32 {
	trimLen := x.stats.RawTrim.TrimLen
	if trimLen == 0 || alphas == 0 {
		return 0
	}
	if x.form&morphologyPureAlpha != 0 {
		return 1.0
	}
	if x.form&morphologyCleanIdent != 0 {
		if trimLen >= 16 && digits*2 >= trimLen {
			return 0.35
		}
		return 0.85
	}
	if trimLen <= 4 && symbols == 1 && x.stats.Freq['.'] == 1 && alphas >= 1 && alphas+digits+1 == trimLen {
		return 0.85
	}
	if symbols == 0 && digits == 0 && spaces > 0 && alphas+spaces == origLen {
		return 0.65
	}
	return clamp01(0.35 * float64(alphas) / float64(origLen))
}

func (x byteStatistics) computeHashUUIDLike(digits, alphas int) float32 {
	if x.form&morphologyStandardUUID != 0 {
		return 1.0
	}
	trimLen := x.stats.RawTrim.TrimLen
	if trimLen >= 16 && x.form&morphologyPureHex != 0 && digits > 0 && alphas > 0 {
		switch trimLen {
		case 16, 24, 32, 40, 48, 56, 64, 96, 128:
			return 0.98
		default:
			if trimLen%2 == 0 {
				return 0.80
			}
		}
	}
	return 0
}

func (x byteStatistics) computeB64JWTLike(origLen, b64Chars, uppers, lowers, digits, caseFlips, decodedB64Len int) float32 {
	trim := &x.stats.RawTrim
	if x.form&morphologyTrailingDotJWT != 0 || x.form&morphologyJWTBody != 0 {
		// The accepting states admit whitespace only outside the token.
		// Spaces counts all six bytes in morphWS, even for long runs.
		// A bare token begins with 'e', so the first non-space byte
		// disambiguates the case-insensitive prefix without a length DFA.
		tokenLen := origLen - x.stats.Spaces
		if trim.FirstByte|0x20 == 'b' {
			tokenLen -= len("Bearer")
		}
		if tokenLen >= 12 {
			return 1.0
		}
		return 0
	}
	n := trim.TrimLen
	// A whole-input Base64 match has no whitespace or Bearer prefix.
	if n < 12 || b64Chars != origLen || uppers == 0 || lowers == 0 {
		return 0
	}
	hasEqSuf := trim.LastByte == '='
	if digits > 0 || hasEqSuf {
		score := 0.72
		if n%4 == 0 {
			score += 0.18
		}
		if hasEqSuf {
			score += 0.10
		}
		return clamp01(score)
	}
	if n >= 24 && n%4 == 0 && uppers >= 4 && lowers >= 8 && (decodedB64Len >= 12 || caseFlips >= 6) {
		return 0.90
	}
	return 0
}

func cleanEmailOrTimestamp(st *ragel.StreamStats, isDec bool, form uint64) bool {
	trim := trackTrimStats(st, isDec)
	if trim.TrimLen >= 6 && trim.TrimLen <= 96 && form&morphologyCleanEmail != 0 {
		return true
	}
	return trim.TrimLen >= 19 && trim.TrimLen <= 35 && form&morphologyCleanTimestamp != 0
}

func structuredLike(st *ragel.StreamStats, isDec bool, form uint64, hasXMLClose, hasHTMLDoc bool) float32 {
	trim := trackTrimStats(st, isDec)
	if trim.TrimLen < 2 {
		return 0
	}
	if form&morphologyStructJSONRich != 0 {
		return 0.95
	}
	if form&morphologyStructJSONBare != 0 {
		return 0.65
	}
	if trim.FirstByte == '<' && trim.LastByte == '>' && hasXMLClose {
		if hasHTMLDoc {
			return 0
		}
		return 0.85
	}
	if form&morphologyFormKV != 0 {
		return 0.92
	}
	if trim.TrimLen >= 4 && trim.TrimLen <= 96 && form&morphologySingleCleanKV != 0 {
		return 0.88
	}
	return 0
}

func uriPathLike(st *ragel.StreamStats, form uint64, slashes, backslashes, spaces, highBytes int) float32 {
	if st.RawTrim.TrimLen < 2 {
		return 0
	}
	if form&morphologySchemeStd6 != 0 && spaces == 0 {
		return 0.96
	}
	if form&morphologyPathLead != 0 && spaces == 0 && !st.HasAnyActiveByte(false, &maskAngleBrackets) {
		return 0.88
	}
	if slashes >= 2 && spaces == 0 && !st.HasAnyActiveByte(false, &maskURISlashInvalid) && highBytes < 18 {
		return 0.72
	}
	if backslashes >= 2 && spaces == 0 && !st.HasAnyActiveByte(false, &maskNewlines) && highBytes < 18 {
		return 0.68
	}
	return 0
}

// Encoding density refers to the original segment. Quotes and nesting
// refer to the morphology window, which can be a smaller focused span.
func (x byteStatistics) projectEncodingAndDelimiters(
	cv *canonicalView, segmentBytes, focusBytes int,
	unclosedQuote bool, bracketImbalance int, v2 *PVec2x,
) {
	st := x.stats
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
		if !(quotesSingle == 1 && quotesDouble == 0 && quotesTick == 0 && st.Spaces >= 2 && x.form&morphologyApostropheProse != 0) {
			quoteScore += 0.58
		}
	} else if quoteScore > 0.42 {
		quoteScore = 0.42
	}
	v2[DimQuoteImbalance] = clamp01(quoteScore)
	v2[DimBracketNesting] = clamp01(float64(minInt(st.RawMaxBracketNest, 4))*0.14 + float64(bracketImbalance)*0.28)
}

func projectNormalizedText(st *ragel.StreamStats, v2 *PVec2x) {
	if v2[DimStructuredLike] < 0.50 && maskHas(&st.NormByteMask, ' ') && v2[DimNaturalTextLike] < 0.72 && !st.HasAnyActiveByte(true, &maskDecNatInvalid) {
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
func suppressSafeURI(st *ragel.StreamStats, decoded bool, form uint64, v2 *PVec2x) {
	rawOnly := !decoded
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
	normIsHTTP := noSpaces && form&morphologySchemeHTTP != 0
	normIsCleanPath := trimSt.TrimLen >= 4 && form&morphologyCleanPath != 0 &&
		slashCnt >= 2 && noSpaces && v2[DimPrimSensitivePath] == 0
	if (v2[DimURIPathLike] >= 0.85 || normIsHTTP || normIsCleanPath) && form&morphologyDoubleSlash == 0 {
		v2[Dim2xSuppressSafeURI] = 0.92
	} else if checkEmailOrTS && cleanEmailOrTimestamp(st, decoded, form) {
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

// Standalone segments use the same numerical projection as HTTP.
