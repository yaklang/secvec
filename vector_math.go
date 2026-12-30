package secvec

import (
	"math"

	"github.com/yaklang/minirehs/ragel"

	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/projector"
)

func clamp01(x float64) float32                  { return projector.Clamp(x) }
func clampScalar01(x float64) float32            { return projector.Ratio(x) }
func normalizeGram(dst *[SketchDimCount]float32) { projector.NormalizeSketch(dst) }
func computeNaturalTextLike(n int, valid bool, high, alpha, vowels, spaces, symbols int) float32 {
	return projector.NaturalTextLike(n, valid, high, alpha, vowels, spaces, symbols)
}
func writePackedSpectrum(q uint64, sum, total int, dst []float32) {
	projector.WriteSpectrum(q, sum, total, dst)
}

// All supported scalar widths use the same normalization.
var scalarLenLog = func() (a [maxHTTPFastScalarBytes + 1]float32) {
	for i := range a {
		a[i] = projector.Length(i)
	}
	return
}()

// Decimal scalars stop at 24 bytes. The longest accepted hex digest
// needs 62 rolling keys. The first key is a trigram and each
// subsequent key also contains the three-byte suffix. Neither the
// ranker nor the winners need to read the input a second time.
const (
	maxPendingDecimal = fielddecision.DecimalLimit
	maxPendingScalar  = 64
	maxPendingRaw     = 768
)

type scalarKind = fielddecision.ScalarKind

const (
	cleanHex       = fielddecision.ScalarHex
	cleanIdent     = fielddecision.ScalarIdentifier
	cleanNumber    = fielddecision.ScalarNumber
	cleanDotTilde  = fielddecision.ScalarDotted
	cleanTimestamp = fielddecision.ScalarTime
)

func zeroSignalLenAndEnt(rawLen int) (lenLog, ent float32) {
	if rawLen <= 0 {
		return 0, 0
	}
	if rawLen < len(scalarLenLog) {
		lenLog = scalarLenLog[rawLen]
	} else {
		lenLog = float32(clamp01(math.Log1p(float64(rawLen)) / math.Log1p(4096)))
	}
	if rawLen > 1 {
		ent = min(float32(0.50), 0.42*lenLog)
	}
	return lenLog, ent
}

// TransitionSpectrum projects the 6 x 6 transition counts into the eight
// signed coordinates used for payloads. total is the number of original
// byte transitions. Both the counts and denominator must be non-negative.
func TransitionSpectrum(counts [36]int, total int) (v [TransitionDimCount]float32) {
	projectSyntaxSpectrum(&counts, total, nil, v[:])
	return v
}

// HistogramEntropy computes bits per byte in increasing byte order.
// A non-nil mask selects occupied bins. Its bit positions and counts
// must describe the same histogram.
func HistogramEntropy(freq *[256]uint16, mask *[4]uint64, n int) float64 {
	if freq == nil || n <= 1 {
		return 0
	}
	if mask == nil {
		return shannonEntropy(freq, n)
	}
	return shannonEntropyMasked(freq, mask, n)
}

// RegionEntropy projects an observed histogram with the requested
// denominator. A committed reduction is valid only over the full extent.
func RegionEntropy(out ragel.RegionOutput, n int) (float64, bool) {
	st := out.BorrowStats()
	if st == nil || n < 0 {
		return 0, false
	}
	var h float64
	var ok bool
	if n == st.BytesTotal {
		h, ok = out.Facts().Entropy()
	}
	return entropyAtWidth(st, n, h, ok), true
}

func entropyAtWidth(st *ragel.StreamStats, n int, cached float64, valid bool) float64 {
	if valid && n == st.BytesTotal {
		return cached
	}
	return shannonEntropyMasked(&st.Freq, &st.RawByteMask, n)
}
