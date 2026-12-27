package secvec

import (
	"math"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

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
	if !delay || n < 3 {
		finishFactSketch((*[SketchDimCount]float32)(v[SketchDimStart:SketchDimStart+SketchDimCount]), stats.Sketch, n)
	}
	if n > 1 {
		v[DimShannonEntropy] = clampScalar01(stats.Entropy / 8)
		if !delay {
			writePackedSpectrum(stats.Channels, n-1, n-1, v[TransitionDimStart:SketchDimStart])
		}
	}
	var d ragel.Distribution
	d.Width, d.Tags, d.Adjacent, d.Periodic, d.Spread = n, uint16(stats.Tags), uint16(stats.Adjacent), uint16(stats.Lag3), stats.Spread
	for i := range d.Counts {
		d.Counts[i] = uint16(byte(stats.Counts >> (8 * i)))
	}
	for i, c := range stats.Split {
		d.Split[i] = ragel.DistributionSplit{Head: uint16(c.Head), Total: uint16(c.Total)}
	}
	scalarFeatures(&v, &d, kind, boolean, true, false, 0)
	return v, true
}

const maxHTTPFastScalarBytes = fieldplan.MaxScalarWidth

// Both producers use identical lane and feature definitions. A compact
// terminal only distinguishes dash and underscore. A delimited column
// supplies the declared symbol set and its original boundary marks.
func scalarFeatures(v *PVec2x, d *ragel.Distribution, kind scalarKind, boolean, compact, listed bool, escapes int) {
	n, count := d.Width, &d.Counts
	if n > 2 {
		v[DimRepeatRunRatio] = clampScalar01(math.Max(float64(d.Adjacent)/float64(n-1), .75*float64(d.Periodic)/float64(n-1)))
		v[DimTokenSwitchRate] = clampScalar01(float64(count[fieldplan.LaneSwitches]) / float64(n-1) * 1.4)
	}
	v[DimPayloadLenLog] = scalarLenLog[n]
	digits, lower, upper := int(count[fieldplan.LaneDigits]), int(count[fieldplan.LaneLower]), int(count[fieldplan.LaneUpper])
	alpha := lower + upper
	symbols := n - digits - alpha
	if symbols > 0 {
		distinct := bits.OnesCount16(d.Tags)
		if compact {
			distinct = max(1, bits.OnesCount16(d.Tags&(fieldplan.HasDash|fieldplan.HasUnderscore)))
		}
		v[DimSymbolRichness] = clampScalar01(float64(distinct) / float64(min(20, n)))
		v[DimSymbolDensity] = clampScalar01(float64(symbols) / float64(n))
	}
	if compact && kind == cleanNumber {
		v[DimNumericPurity] = 1
		return
	}
	flips := int(count[fieldplan.LaneFlips])
	if pairs := count[fieldplan.LaneAlphaPairs]; pairs > 0 {
		v[DimCaseFlipRate] = clampScalar01(float64(flips) / float64(pairs) * 1.6)
	}
	if n >= 48 && (!compact || kind == cleanIdent || n == 64) {
		v[DimEntropyJump] = clamp01(d.Spread / 5)
	}
	if kind != cleanNumber || d.Split[1].Total != 0 {
		v[DimHeadTailDiverge] = scalarDivergence(n, int(d.Split[0].Head), int(d.Split[1].Head), digits, int(d.Split[1].Total))
	}
	if kind == cleanNumber {
		v[DimNumericPurity] = 1
		return
	}
	if kind == cleanDotTilde || kind == cleanTimestamp || listed {
		if kind == cleanTimestamp {
			v[Dim2xSuppressSafeURI] = .95
		}
		if escapes > 0 {
			v[DimURLEncodeDensity] = clamp01(float64(3*escapes) / float64(n) * 1.5)
			v[DimNestedEncodeDepth] = .45
		}
		singleDot := !listed && symbols == 1 && d.Tags&fieldplan.HasDot != 0
		if singleDot && alpha == 0 && (d.FirstTags|d.LastTags)&fieldplan.HasDot == 0 {
			v[DimNumericPurity] = .90
		} else if digits == 0 || alpha > 0 || symbols > 1 {
			v[DimNumericPurity] = clamp01(.25 * float64(digits) / float64(n))
		} else {
			v[DimNumericPurity] = clamp01(.42 * float64(digits) / float64(n))
		}
		if alpha > 0 {
			if singleDot && n <= 4 {
				v[DimAlphaIdentPurity] = .85
			} else {
				v[DimAlphaIdentPurity] = clamp01(.35 * float64(alpha) / float64(n))
			}
		}
		return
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
		v[DimNaturalTextLike] = computeNaturalTextLike(n, true, 0, alpha, int(count[fieldplan.LaneVowels]), 0, symbols)
		return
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
	if n >= 16 && int(count[fieldplan.LaneHex]) == n && digits > 0 && alpha > 0 {
		if n <= 64 && n%8 == 0 || n == 96 || n == 128 {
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
	return
}
