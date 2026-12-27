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
