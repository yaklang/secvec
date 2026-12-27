package secvec

import (
	"math"
	"runtime"

	"github.com/yaklang/secvec/internal/fielddecision"
)

// 6 byte-level syntax role classes for the 6x6 Markov transition spectrum:
// 0=Alpha, 1=Digit, 2=Quote, 3=Bracket, 4=Op/Punct, 5=Space/Ctrl
const (
	synAlpha   = 0
	synDigit   = 1
	synQuote   = 2
	synBracket = 3
	synOp      = 4
	synSpace   = 5
)

func clamp01(x float64) float32 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	return float32(x)
}

// The strict scalar gates admit at most 64 bytes. That also bounds each
// byte lane of their packed transition accumulators to 63.
var scalarLenLog = func() (a [65]float32) {
	for i := range a {
		a[i] = clamp01(math.Log1p(float64(i)) / math.Log1p(4096.0))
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

// projectSyntaxSpectrum projects the 6x6 byte-role Markov transitions together with the
// 12x12 minirehs/ragel operator Bigram transition matrix into the 8 grey-box dimensions [40..47].
// Uses exact zero-sum, pairwise-orthogonal rows from a 36x36 Paley Hadamard matrix and H16 rows.
var hadamard36Masks = [TransitionDimCount]uint64{
	0xd18b3462f, 0xa316a8c5f, 0x462d918bf, 0x8c5b2317d,
	0x2e747462d, 0x5ce868c5b, 0xb9d0518b7, 0x73a0e316d,
}

// Each lane counts the positive transitions in one Hadamard row.
// The observed sum can differ from the normalization denominator.
func writePackedSpectrum(packed uint64, sum, total int, dst []float32) {
	scale := 1.5 / float64(max(total, 1))
	for k := range TransitionDimCount {
		v := float64(2*int(byte(packed))-sum) * scale
		dst[k] = float32(min(1.0, max(-1.0, v)))
		packed >>= 8
	}
}

func computeNaturalTextLike(origLen int, validUTF8 bool, highBytes, alphas, vowels, spaces, symbols int) float32 {
	if !validUTF8 || origLen < 6 {
		return 0
	}
	fn := float64(origLen)
	symRatio := float64(symbols) / fn
	if highBytes >= 6 && symRatio < 0.15 {
		return clamp01(0.65 + 0.35*(float64(highBytes)/fn))
	}
	if spaces >= 1 && float64(alphas)/fn >= 0.50 && symRatio < 0.15 {
		vRatio := float64(vowels) / math.Max(float64(alphas), 1.0)
		if vRatio >= 0.22 && vRatio <= 0.58 {
			return clamp01(0.60 + math.Min(0.40, float64(spaces)/fn*2.0))
		}
	}
	return 0
}

func normalizeGram(dst *[SketchDimCount]float32) {
	var sq float64
	for _, x := range dst {
		sq += float64(x * x)
	}
	if sq > 1e-12 {
		inv := float32(1.0 / math.Sqrt(sq))
		for i := range dst {
			dst[i] *= inv
		}
	}
}

// The existing gates allow at most 64 ASCII bytes. Summing eight
// byte-sized counters in one word cannot carry into a neighboring lane.
type scalarCounts uint64

const (
	scDigits = 8 * iota
	scLower
	scUpper
	scHex
	scVowels
	scFlips
	scAlphaPairs
	scSwitches
)

func (s scalarCounts) get(shift uint) int { return int(byte(s >> shift)) }

// Scalar features are finite ratios. On arm64 these bounds compile to
// FMAXD and FMIND. Keep the division and both bounds in float64 so that
// feature rounding still happens exactly once, at the final conversion.
func clampScalar01(x float64) float32 {
	if runtime.GOARCH == "arm64" {
		return float32(min(1., max(0., x)))
	}
	return clamp01(x)
}

func scalarDivergence(length, headDigits, headOps, digits, ops int) float32 {
	h := length / 2
	if h < 4 {
		return 0
	}
	t := length - h
	tailDigits, tailOps := digits-headDigits, ops-headOps
	// Use the original role order and denominators. Only alpha,
	// digit and operator roles are possible on the scalar path.
	l1 := math.Abs(float64(h-headDigits-headOps)/float64(h) - float64(t-tailDigits-tailOps)/float64(t))
	l1 += math.Abs(float64(headDigits)/float64(h) - float64(tailDigits)/float64(t))
	l1 += math.Abs(float64(headOps)/float64(h) - float64(tailOps)/float64(t))
	return clampScalar01(l1 * .5)
}

type scalarKind = fielddecision.ScalarKind

const (
	cleanHex       = fielddecision.ScalarHex
	cleanIdent     = fielddecision.ScalarIdentifier
	cleanNumber    = fielddecision.ScalarNumber
	cleanDotTilde  = fielddecision.ScalarDotted
	cleanTimestamp = fielddecision.ScalarTime
)
