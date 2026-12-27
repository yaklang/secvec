package secvec

import (
	"math"

	"github.com/yaklang/minirehs/ragel"
)

const (
	scalarHasDash uint8 = 1 << iota
	scalarHasUnderscore
)

// compileScalarRollup declares the statistics for a single admitted
// scalar view. Its alphabet is a union, never a proof of scalar syntax.
// Use the weight constants directly: engine plans can be built before
// package init functions populate any derived tables.
func compileScalarRollup() *ragel.RollupPlan {
	const (
		lower = iota + 1
		upper
		digit
		operator
		underscore
	)
	s := ragel.RollupSpec{MaxWidth: 64, Window: 24, FoldedSketch: true}
	for i := range s.Symbols {
		b := byte(i)
		a := &s.Symbols[i]
		switch {
		case b >= 'a' && b <= 'z':
			a.Class, a.Counts = lower, 1<<(scLower/8)
		case b >= 'A' && b <= 'Z':
			a.Class, a.Counts = upper, 1<<(scUpper/8)
		case b >= '0' && b <= '9':
			a.Class, a.Counts, a.Split = digit, 1<<(scDigits/8), 1
		case b == '-':
			a.Class, a.Tags, a.Split = operator, scalarHasDash, 2
		case b == '+' || b == '.' || b == '~' || b == ':':
			a.Class = operator
		case b == '_':
			a.Class, a.Tags = underscore, scalarHasUnderscore
		default:
			continue
		}
		c := b | 32
		if a.Class == digit || c >= 'a' && c <= 'f' {
			a.Counts |= 1 << (scHex / 8)
		}
		if c == 'a' || c == 'e' {
			a.Counts |= 1 << (scVowels / 8)
		}
	}
	// The underscore contributes to symbol density but has the alpha
	// transition role. Case pairs require two actual letters.
	roles := [...]int{lower: synAlpha, upper: synAlpha, digit: synDigit, operator: synOp, underscore: synAlpha}
	for from := 1; from < len(roles); from++ {
		for to := 1; to < len(roles); to++ {
			e := &s.Edges[from][to]
			column := uint(roles[from]*6 + roles[to])
			for k, mask := range hadamard36Masks {
				e.Channels |= uint8(mask>>column&1) << k
			}
			if roles[from] != roles[to] {
				e.Counts |= 1 << (scSwitches / 8)
			}
			if from <= upper && to <= upper {
				e.Counts |= 1 << (scAlphaPairs / 8)
				if from != to {
					e.Counts |= 1 << (scFlips / 8)
				}
			}
		}
	}
	p, err := ragel.CompileRollup(s)
	if err != nil {
		panic(err)
	}
	return p
}

// projectFactScalar uses only one committed view. The caller supplies
// the accepted kind and the exact boolean spelling fact for that view.
// A missing proof cannot be reconstructed from a histogram or sketch.
func projectFactScalar(stats ragel.Rollup, kind scalarKind, boolean bool) (v PVec2x, ok bool) {
	return scalarVector(stats, kind, boolean, false)
}

func finishFactSketch(dst *[SketchDimCount]float32, sketch [SketchDimCount]int16, n int) {
	for i, x := range sketch {
		dst[i] = float32(x) * .25
	}
	if n >= 3 {
		normalizeGram(dst)
	}
}

// Delayed projection retains only counts. Selection and ranking cannot
// acquire access to the source spelling or restart a terminal.
func scalarVector(stats ragel.Rollup, kind scalarKind, boolean, delay bool) (v PVec2x, ok bool) {
	n := stats.Width
	if !stats.Complete || n < 1 || n > 64 || kind != cleanNumber && kind != cleanIdent && kind != cleanHex {
		return v, false
	}
	count := scalarCounts(stats.Counts)
	if !delay || n < 3 {
		finishFactSketch((*[SketchDimCount]float32)(v[SketchDimStart:SketchDimStart+SketchDimCount]), stats.Sketch, n)
	}
	if n > 1 {
		v[DimShannonEntropy] = clampScalar01(stats.Entropy / 8)
		if !delay {
			writePackedSpectrum(stats.Channels, n-1, n-1, v[TransitionDimStart:SketchDimStart])
		}
	}
	if n > 2 {
		v[DimRepeatRunRatio] = clampScalar01(math.Max(float64(stats.Adjacent)/float64(n-1), .75*float64(stats.Lag3)/float64(n-1)))
		v[DimTokenSwitchRate] = clampScalar01(float64(count.get(scSwitches)) / float64(n-1) * 1.4)
	}
	v[DimPayloadLenLog] = scalarLenLog[n]
	digits, lower, upper := count.get(scDigits), count.get(scLower), count.get(scUpper)
	alpha := lower + upper
	symbols := n - digits - alpha
	if symbols > 0 {
		distinct := 1
		if stats.Tags&(scalarHasDash|scalarHasUnderscore) == scalarHasDash|scalarHasUnderscore {
			distinct++
		}
		v[DimSymbolRichness] = clampScalar01(float64(distinct) / float64(min(20, n)))
		v[DimSymbolDensity] = clampScalar01(float64(symbols) / float64(n))
	}
	if kind == cleanNumber {
		v[DimNumericPurity] = 1
		return v, true
	}
	flips := count.get(scFlips)
	if pairs := count.get(scAlphaPairs); pairs > 0 {
		v[DimCaseFlipRate] = clampScalar01(float64(flips) / float64(pairs) * 1.6)
	}
	v[DimHeadTailDiverge] = scalarDivergence(n, int(stats.Split[0].Head), int(stats.Split[1].Head), digits, int(stats.Split[1].Total))
	if n >= 48 && (kind == cleanIdent || n == 64) {
		v[DimEntropyJump] = clamp01(stats.Spread / 5)
	}
	mixed := upper > 0 && lower > 0
	alternating := upper >= 4 && lower >= 8 && flips >= 6
	if kind == cleanHex {
		if alpha > 0 {
			v[DimAlphaIdentPurity] = .85
			if digits*2 >= n {
				v[DimAlphaIdentPurity] = .35
			}
		}
		if n == 36 {
			v[DimHashLike] = 1
		} else if digits > 0 && alpha > 0 {
			v[DimHashLike] = .98
		}
		if mixed && (digits > 0 || alternating) {
			v[DimB64JWTLike] = .90
		}
		v[DimNaturalTextLike] = computeNaturalTextLike(n, true, 0, alpha, count.get(scVowels), 0, symbols)
		return v, true
	}
	if boolean && (n == 4 || n == 5) {
		v[DimNumericPurity] = .8
	} else {
		v[DimNumericPurity] = clampScalar01(.25 * float64(digits) / float64(n))
	}
	switch {
	case alpha == n:
		v[DimAlphaIdentPurity] = 1
	case n >= 16 && digits*2 >= n:
		v[DimAlphaIdentPurity] = .35
	default:
		v[DimAlphaIdentPurity] = .85
	}
	if n >= 16 && count.get(scHex) == n && digits > 0 && alpha > 0 {
		if n%8 == 0 {
			v[DimHashLike] = .98
		} else if n%2 == 0 {
			v[DimHashLike] = .80
		}
	}
	if n >= 12 && mixed {
		if digits > 0 {
			v[DimB64JWTLike] = .72
		}
		if n%4 == 0 && (digits > 0 || n >= 24 && alternating) {
			v[DimB64JWTLike] = .90
			v[DimAlphaIdentPurity] = .28
			v[Dim2xSuppressCleanStruct] = .95
		}
	}
	return v, true
}
