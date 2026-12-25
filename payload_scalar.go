package secvec

import (
	"math"
	"math/bits"
	"runtime"
)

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

type scalarSymbol struct {
	counts scalarCounts
	class  uint8
}

type scalarStep struct {
	counts   scalarCounts
	spectrum uint64
}

var scalarSymbols [128]scalarSymbol
var scalarSteps [8][8]scalarStep
var asciiScalarSymbols [128]scalarSymbol
var asciiScalarSteps [16][16]scalarStep

// Build after hadamard36Packed. Class zero is the start sentinel.
// Underscore is an alpha for role transitions and a symbol for density.
func initScalarTables() {
	const (
		lower = iota + 1
		upper
		digit
		operator
		underscore
		quote
		bracket
		space
	)
	for i := range scalarSymbols {
		b := byte(i)
		var s scalarSymbol
		switch {
		case 'a' <= b && b <= 'z':
			s = scalarSymbol{1 << scLower, lower}
		case 'A' <= b && b <= 'Z':
			s = scalarSymbol{1 << scUpper, upper}
		case '0' <= b && b <= '9':
			s = scalarSymbol{1 << scDigits, digit}
		case b == '-' || b == '+' || b == '.' || b == '~' || b == ':':
			s.class = operator
		case b == '_':
			s.class = underscore
		}
		if isHexChar(b) {
			s.counts |= 1 << scHex
		}
		if b|32 == 'a' || b|32 == 'e' {
			s.counts |= 1 << scVowels
		}
		scalarSymbols[i] = s

		var as scalarSymbol
		switch {
		case 'a' <= b && b <= 'z':
			as = scalarSymbol{1 << scLower, lower}
		case 'A' <= b && b <= 'Z':
			as = scalarSymbol{1 << scUpper, upper}
		case '0' <= b && b <= '9':
			as = scalarSymbol{1 << scDigits, digit}
		case b == '_':
			as.class = underscore
		case b == '\'' || b == '"' || b == '`':
			as.class = quote
		case b == '(' || b == ')' || b == '[' || b == ']' || b == '{' || b == '}' || b == '<' || b == '>':
			as.class = bracket
		case b <= 0x20 || b == 0x7f:
			as.class = space
		default:
			as.class = operator
		}
		if isHexChar(b) {
			as.counts |= 1 << scHex
		}
		switch b | 32 {
		case 'a', 'e', 'i', 'o', 'u':
			as.counts |= 1 << scVowels
		}
		asciiScalarSymbols[i] = as
	}
	roles := [...]int{lower: synAlpha, upper: synAlpha, digit: synDigit, operator: synOp, underscore: synAlpha}
	for p := 1; p < len(roles); p++ {
		for q := 1; q < len(roles); q++ {
			edge := &scalarSteps[p][q]
			edge.spectrum = hadamard36Packed[roles[p]*6+roles[q]]
			if roles[p] != roles[q] {
				edge.counts |= 1 << scSwitches
			}
			if p <= upper && q <= upper {
				edge.counts |= 1 << scAlphaPairs
				if p != q {
					edge.counts |= 1 << scFlips
				}
			}
		}
	}
	asciiRoles := [...]int{
		lower:      synAlpha,
		upper:      synAlpha,
		digit:      synDigit,
		operator:   synOp,
		underscore: synAlpha,
		quote:      synQuote,
		bracket:    synBracket,
		space:      synSpace,
	}
	for p := 1; p < len(asciiRoles); p++ {
		for q := 1; q < len(asciiRoles); q++ {
			edge := &asciiScalarSteps[p][q]
			edge.spectrum = hadamard36Packed[asciiRoles[p]*6+asciiRoles[q]]
			if asciiRoles[p] != asciiRoles[q] {
				edge.counts |= 1 << scSwitches
			}
			if p <= upper && q <= upper {
				edge.counts |= 1 << scAlphaPairs
				if p != q {
					edge.counts |= 1 << scFlips
				}
			}
		}
	}
}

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

type scalarKind uint8

const (
	cleanHex scalarKind = iota
	cleanIdent
	cleanNumber
	cleanDotTilde
	cleanTimestamp
)

// projectScalar receives only prevalidated scalars and a zero destination.
// Count, project and hash in the same traversal. Initial zero history
// cannot match the nonzero bytes accepted by any of the three gates.
func projectScalar(raw []byte, kind scalarKind, v *PVec2x) {
	projectScalarCandidate(raw, kind, v, nil)
}

func projectScalarCandidate(raw []byte, kind scalarKind, v *PVec2x, pending *pendingSpectrum) {
	n := len(raw)
	var freq [128]uint8
	var seen, repeated [2]uint64
	var count scalarCounts
	var packed uint64
	var headDigits, headOps, repeat, periodic int
	var history, gram uint32
	var prev uint8
	lazyGrams := pending != nil && n >= 3 && len(pending.lazyRaw) >= n
	delayGrams := !lazyGrams && pending != nil && pending.grams != nil
	dst := (*[SketchDimCount]float32)(v[SketchDimStart : SketchDimStart+SketchDimCount])
	for i, b := range raw {
		if i == n/2 {
			headDigits = count.get(scDigits)
			headOps = int(freq['-'])
		}
		freq[b]++
		k, bit := b>>6, uint64(1)<<(b&63)
		repeated[k] |= seen[k] & bit
		seen[k] |= bit
		a := scalarSymbols[b]
		// Both indices are private three-bit codes. The table includes
		// the first-byte sentinel, which contributes no transition.
		step := scalarSteps[prev&7][a.class&7]
		prev = a.class
		count += a.counts + step.counts
		packed += step.spectrum
		if byte(history) == b {
			repeat++
		}
		if byte(history>>16) == b {
			periodic++
		}
		history = history<<8 | uint32(b)
		if !lazyGrams {
			gram = gram<<8 | uint32(asciiLowerLUT[b])
			if i >= 2 {
				if delayGrams {
					pending.grams[i-2] = gram
				} else {
					if i >= 3 {
						sketchGram4(uint64(gram), dst)
					}
					sketchGram3(uint64(gram&0xffffff), dst)
				}
			}
		}
	}
	if n < 3 {
		shortGram(gram, n, dst)
	} else if pending == nil {
		normalizeGram(dst)
	}
	// Singletons make a zero contribution. Preserve summation order
	// across the three original scalar alphabets.
	if n > 1 {
		var sum float64
		for j, mask := range repeated {
			for mask != 0 {
				at := j*64 + bits.TrailingZeros64(mask)
				sum += entropyCLog2CLUT[freq[at]]
				mask &= mask - 1
			}
		}
		v[DimShannonEntropy] = clampScalar01((entropyLog2LUT[n] - sum/float64(n)) / 8)
		if pending != nil {
			pending.packed, pending.n = packed, n
		} else {
			writePackedSpectrum(packed, n-1, n-1, v[TransitionDimStart:SketchDimStart])
		}
	}
	if n > 2 {
		v[DimRepeatRunRatio] = clampScalar01(math.Max(float64(repeat)/float64(n-1), .75*float64(periodic)/float64(n-1)))
		v[DimTokenSwitchRate] = clampScalar01(float64(count.get(scSwitches)) / float64(n-1) * 1.4)
	}
	v[DimPayloadLenLog] = scalarLenLog[n]
	digits, lower, upper := count.get(scDigits), count.get(scLower), count.get(scUpper)
	alpha := lower + upper
	symbols := n - digits - alpha
	if symbols > 0 {
		distinct := 1
		if freq['_'] != 0 && freq['-'] != 0 {
			distinct++
		}
		v[DimSymbolRichness] = clampScalar01(float64(distinct) / float64(min(20, n)))
		v[DimSymbolDensity] = clampScalar01(float64(symbols) / float64(n))
	}
	if kind == cleanNumber {
		v[DimNumericPurity] = 1
		return
	}
	if pairs := count.get(scAlphaPairs); pairs > 0 {
		v[DimCaseFlipRate] = clampScalar01(float64(count.get(scFlips)) / float64(pairs) * 1.6)
	}
	v[DimHeadTailDiverge] = scalarDivergence(n, headDigits, headOps, digits, int(freq['-']))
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
		if upper > 0 && lower > 0 && (digits > 0 || upper >= 4 && lower >= 8 && count.get(scFlips) >= 6) {
			v[DimB64JWTLike] = .90
		}
		v[DimNaturalTextLike] = computeNaturalTextLike(n, true, 0, alpha, count.get(scVowels), 0, symbols)
		// Preserve the original 24-byte entropy windows for the
		// only admitted width that can contain two of them.
		if n == 64 {
			v[DimEntropyJump] = computeLocalEntropyJump(raw)
		}
		return
	}
	if n == 4 && httpEqualFold(raw, "true") || n == 5 && httpEqualFold(raw, "false") {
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
		switch n {
		case 16, 24, 32, 40, 48, 56, 64:
			v[DimHashLike] = .98
		default:
			if n%2 == 0 {
				v[DimHashLike] = .80
			}
		}
	}
	if n >= 12 && upper > 0 && lower > 0 {
		if digits > 0 {
			v[DimB64JWTLike] = .72
			if n%4 == 0 {
				v[DimB64JWTLike] = .90
				v[DimAlphaIdentPurity] = .28
				v[Dim2xSuppressCleanStruct] = .95
			}
		} else if n >= 24 && n%4 == 0 && upper >= 4 && lower >= 8 && count.get(scFlips) >= 6 {
			v[DimB64JWTLike] = .90
			v[DimAlphaIdentPurity] = .28
			v[Dim2xSuppressCleanStruct] = .95
		}
	}
	if n >= 48 {
		v[DimEntropyJump] = computeLocalEntropyJump(raw)
	}
}

const maxHTTPFastScalarBytes = 2047

var httpScalarLenLog = func() (a [maxHTTPFastScalarBytes + 1]float32) {
	for i := range a {
		if i < len(scalarLenLog) {
			a[i] = scalarLenLog[i]
		} else {
			a[i] = clampScalar01(math.Log1p(float64(i)) / math.Log1p(4096.0))
		}
	}
	return
}()

// projectHTTPScalarCandidate projects prevalidated HTTP screening scalars of
// width 1..2047 bytes (including dotted/tilde cookie scalars) bit-identically
// to projectScannedWord without uint8 lane overflow.
func projectHTTPScalarCandidate(raw []byte, kind scalarKind, v *PVec2x, pending *pendingSpectrum) {
	n := len(raw)
	if n <= maxPendingScalar && kind != cleanDotTilde && kind != cleanTimestamp {
		projectScalarCandidate(raw, kind, &(*v), pending)
		return
	}
	var freq [128]uint16
	var seen, repeated [2]uint64
	var digits, lower, upper, hexCnt, vowels, flips, alphaPairs, switches int
	var sumPos [TransitionDimCount]int
	var packed256 uint64
	var headDigits, headOps, repeat, periodic int
	var history, gram uint32
	var prev uint8
	lazyGrams := pending != nil && n >= 3 && len(pending.lazyRaw) >= n
	packedDefer := !lazyGrams && pending != nil && pending.packedKeyBytes != 0 && len(pending.grams) >= (n+3)/4
	if pending != nil && n > maxPendingScalar && !packedDefer {
		pending.grams = nil
	}
	delayGrams := !lazyGrams && pending != nil && pending.grams != nil && !packedDefer
	dst := (*[SketchDimCount]float32)(v[SketchDimStart : SketchDimStart+SketchDimCount])
	for base := 0; base < n; base += 255 {
		end := min(n, base+255)
		var chunkCount scalarCounts
		var chunkPacked uint64
		for i := base; i < end; i++ {
			b := raw[i]
			if i == n/2 {
				headDigits = digits + chunkCount.get(scDigits)
				headOps = int(freq['-'] + freq['+'] + freq['.'] + freq['~'] + freq[':'])
			}
			freq[b]++
			k, bit := b>>6, uint64(1)<<(b&63)
			repeated[k] |= seen[k] & bit
			seen[k] |= bit
			a := asciiScalarSymbols[b]
			step := asciiScalarSteps[prev&15][a.class&15]
			prev = a.class
			chunkCount += a.counts + step.counts
			chunkPacked += step.spectrum
			if byte(history) == b {
				repeat++
			}
			if byte(history>>16) == b || (b == '.' && byte(history>>8) == '.') {
				periodic++
			}
			history = history<<8 | uint32(b)
			if !lazyGrams {
				gram = gram<<8 | uint32(asciiLowerLUT[b])
				if packedDefer {
					if i&3 == 3 {
						pending.grams[i>>2] = gram
					}
				} else if i >= 2 {
					if delayGrams {
						pending.grams[i-2] = gram
					} else {
						if i >= 3 {
							sketchGram4(uint64(gram), dst)
						}
						sketchGram3(uint64(gram&0xffffff), dst)
					}
				}
			}
		}
		digits += chunkCount.get(scDigits)
		lower += chunkCount.get(scLower)
		upper += chunkCount.get(scUpper)
		hexCnt += chunkCount.get(scHex)
		vowels += chunkCount.get(scVowels)
		flips += chunkCount.get(scFlips)
		alphaPairs += chunkCount.get(scAlphaPairs)
		switches += chunkCount.get(scSwitches)
		if n <= 256 {
			packed256 += chunkPacked
		} else {
			p := chunkPacked
			for k := range TransitionDimCount {
				sumPos[k] += int(byte(p))
				p >>= 8
			}
		}
	}
	if !lazyGrams {
		if packedDefer {
			if (n-1)&3 != 3 {
				pending.grams[(n-1)>>2] = gram
			}
			pending.grams = pending.grams[:(n+3)/4]
		} else if n < 3 {
			shortGram(gram, n, dst)
		} else if !delayGrams {
			normalizeGram(dst)
		}
	}
	if n > 1 {
		var sum float64
		for j, mask := range repeated {
			for mask != 0 {
				at := j*64 + bits.TrailingZeros64(mask)
				sum += entropyCLog2CLUT[freq[at]]
				mask &= mask - 1
			}
		}
		v[DimShannonEntropy] = clampScalar01((entropyLog2LUT[n] - sum/float64(n)) / 8)
		if n <= 256 {
			if pending != nil {
				pending.packed, pending.n = packed256, n
			} else {
				writePackedSpectrum(packed256, n-1, n-1, v[TransitionDimStart:SketchDimStart])
			}
		} else {
			if pending != nil {
				if lazyGrams || packedDefer {
					pending.n = n
				} else {
					pending.n, pending.grams = 0, nil
				}
			}
			total := n - 1
			scale := 1.5 / float64(total)
			for k := range TransitionDimCount {
				val := float64(2*sumPos[k]-total) * scale
				v[TransitionDimStart+k] = float32(min(1.0, max(-1.0, val)))
			}
		}
	}
	if n > 2 {
		v[DimRepeatRunRatio] = clampScalar01(math.Max(float64(repeat)/float64(n-1), .75*float64(periodic)/float64(n-1)))
		v[DimTokenSwitchRate] = clampScalar01(float64(switches) / float64(n-1) * 1.4)
	}
	v[DimPayloadLenLog] = httpScalarLenLog[n]
	alpha := lower + upper
	symbols := n - digits - alpha
	if symbols > 0 {
		distinct := 0
		if freq['_'] != 0 {
			distinct++
		}
		if freq['-'] != 0 {
			distinct++
		}
		if freq['.'] != 0 {
			distinct++
		}
		if freq['~'] != 0 {
			distinct++
		}
		if freq['+'] != 0 {
			distinct++
		}
		if freq[':'] != 0 {
			distinct++
		}
		v[DimSymbolRichness] = clampScalar01(float64(distinct) / float64(min(20, n)))
		v[DimSymbolDensity] = clampScalar01(float64(symbols) / float64(n))
	}
	if n >= 48 {
		v[DimEntropyJump] = computeLocalEntropyJump(raw)
	}
	if kind == cleanNumber {
		v[DimNumericPurity] = 1
		if alphaPairs > 0 {
			v[DimCaseFlipRate] = clampScalar01(float64(flips) / float64(alphaPairs) * 1.6)
		}
		ops := int(freq['-'] + freq['+'] + freq['.'] + freq['~'] + freq[':'])
		if ops > 0 {
			v[DimHeadTailDiverge] = scalarDivergence(n, headDigits, headOps, digits, ops)
		}
		return
	}
	if alphaPairs > 0 {
		v[DimCaseFlipRate] = clampScalar01(float64(flips) / float64(alphaPairs) * 1.6)
	}
	ops := int(freq['-'] + freq['+'] + freq['.'] + freq['~'] + freq[':'])
	v[DimHeadTailDiverge] = scalarDivergence(n, headDigits, headOps, digits, ops)
	if kind == cleanDotTilde || kind == cleanTimestamp {
		if kind == cleanTimestamp {
			v[Dim2xSuppressSafeURI] = .95
		}
		if alpha == 0 && symbols == 1 && freq['.'] == 1 && raw[0] != '.' && raw[n-1] != '.' {
			v[DimNumericPurity] = .90
		} else if digits == 0 || alpha > 0 || symbols > 1 {
			v[DimNumericPurity] = clamp01(.25 * float64(digits) / float64(n))
		} else {
			v[DimNumericPurity] = clamp01(.42 * float64(digits) / float64(n))
		}
		if alpha > 0 {
			if n <= 4 && symbols == 1 && freq['.'] == 1 && alpha+digits+1 == n {
				v[DimAlphaIdentPurity] = .85
			} else {
				v[DimAlphaIdentPurity] = clamp01(.35 * float64(alpha) / float64(n))
			}
		}
		_ = vowels
		return
	}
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
		if upper > 0 && lower > 0 && (digits > 0 || upper >= 4 && lower >= 8 && flips >= 6) {
			v[DimB64JWTLike] = .90
		}
		v[DimNaturalTextLike] = computeNaturalTextLike(n, true, 0, alpha, vowels, 0, symbols)
		return
	}
	if n == 4 && httpEqualFold(raw, "true") || n == 5 && httpEqualFold(raw, "false") {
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
	if n >= 16 && hexCnt == n && digits > 0 && alpha > 0 {
		switch n {
		case 16, 24, 32, 40, 48, 56, 64, 96, 128:
			v[DimHashLike] = .98
		default:
			if n%2 == 0 {
				v[DimHashLike] = .80
			}
		}
	}
	if n >= 12 && upper > 0 && lower > 0 {
		if digits > 0 {
			v[DimB64JWTLike] = .72
			if n%4 == 0 {
				v[DimB64JWTLike] = .90
				v[DimAlphaIdentPurity] = .28
				v[Dim2xSuppressCleanStruct] = .95
			}
		} else if n >= 24 && n%4 == 0 && upper >= 4 && lower >= 8 && flips >= 6 {
			v[DimB64JWTLike] = .90
			v[DimAlphaIdentPurity] = .28
			v[Dim2xSuppressCleanStruct] = .95
		}
	}
}

func embedFastCleanNumeric(raw []byte) (v PVec2x) {
	projectScalar(raw, cleanNumber, &v)
	return
}

func embedFastCleanAlphaIdent(raw []byte) (v PVec2x) {
	projectScalar(raw, cleanIdent, &v)
	return
}

func embedFastCleanUUIDOrHex(raw []byte) (v PVec2x) {
	projectScalar(raw, cleanHex, &v)
	return
}

// projectHTTPDelimitedTelemetryScalar computes the exact 0.0 ULP PVec2x prefix
// for a 1-pass verified clean delimited or single-layer %7C/%3A/%2C telemetry
// scalar (5 <= len(raw) <= 256, 3 <= len(norm) <= 256, rawShape == false,
// decShape == false, B64Len == 0, Quotes == 0, Brackets == 0, Spaces == 0).
func projectHTTPDelimitedTelemetryScalar(raw, norm []byte, pctCount int, structLike float32, v *PVec2x, pending *pendingSpectrum) {
	n := len(raw)
	normLen := len(norm)
	var freq [128]uint16
	var seen, repeated [2]uint64
	var digits, lower, upper, flips, alphaPairs, switches int
	var sumPos [TransitionDimCount]int
	var packed256 uint64
	var headDigits, headOps, repeat, periodic int
	var history uint32
	var prev uint8

	for base := 0; base < n; base += 255 {
		end := min(n, base+255)
		var chunkCount scalarCounts
		var chunkPacked uint64
		for i := base; i < end; i++ {
			b := raw[i]
			if i == n/2 {
				headDigits = digits + chunkCount.get(scDigits)
				headOps = int(freq['-'] + freq['+'] + freq['.'] + freq['~'] + freq[':'] + freq['|'] + freq[','] + freq['%'] + freq['/'] + freq['='] + freq['&'])
			}
			freq[b]++
			k, bit := b>>6, uint64(1)<<(b&63)
			repeated[k] |= seen[k] & bit
			seen[k] |= bit
			a := asciiScalarSymbols[b]
			step := asciiScalarSteps[prev&15][a.class&15]
			prev = a.class
			chunkCount += a.counts + step.counts
			chunkPacked += step.spectrum
			if byte(history) == b {
				repeat++
			}
			if byte(history>>16) == b || (b == '.' && byte(history>>8) == '.') {
				periodic++
			}
			history = history<<8 | uint32(b)
		}
		digits += chunkCount.get(scDigits)
		lower += chunkCount.get(scLower)
		upper += chunkCount.get(scUpper)
		flips += chunkCount.get(scFlips)
		alphaPairs += chunkCount.get(scAlphaPairs)
		switches += chunkCount.get(scSwitches)
		if n <= 256 {
			packed256 += chunkPacked
		} else {
			p := chunkPacked
			for k := range TransitionDimCount {
				sumPos[k] += int(byte(p))
				p >>= 8
			}
		}
	}

	// Sketch12 uses norm when pctCount > 0 (HasDecoded == true), else raw.
	view := raw
	viewLen := n
	if pctCount > 0 {
		view = norm
		viewLen = normLen
	}
	packedDefer := pending != nil && pending.packedKeyBytes != 0 && len(pending.grams) >= (viewLen+3)/4
	if pending != nil && viewLen > maxPendingScalar && !packedDefer {
		pending.grams = nil
	}
	delayGrams := pending != nil && pending.grams != nil && !packedDefer
	dst := (*[SketchDimCount]float32)(v[SketchDimStart : SketchDimStart+SketchDimCount])
	var gram uint32
	for i := 0; i < viewLen; i++ {
		gram = gram<<8 | uint32(asciiLowerLUT[view[i]])
		if packedDefer {
			if i&3 == 3 {
				pending.grams[i>>2] = gram
			}
		} else if i >= 2 {
			if delayGrams {
				pending.grams[i-2] = gram
			} else {
				if i >= 3 {
					sketchGram4(uint64(gram), dst)
				}
				sketchGram3(uint64(gram&0xffffff), dst)
			}
		}
	}
	if packedDefer {
		if (viewLen-1)&3 != 3 {
			pending.grams[(viewLen-1)>>2] = gram
		}
		pending.grams = pending.grams[:(viewLen+3)/4]
	} else if delayGrams {
		pending.grams = pending.grams[:viewLen-2]
	} else if viewLen < 3 {
		shortGram(gram, viewLen, dst)
	} else if pending == nil {
		normalizeGram(dst)
	}

	if n > 1 {
		var sum float64
		for j, mask := range repeated {
			for mask != 0 {
				at := j*64 + bits.TrailingZeros64(mask)
				sum += entropyCLog2CLUT[freq[at]]
				mask &= mask - 1
			}
		}
		v[DimShannonEntropy] = clampScalar01((entropyLog2LUT[n] - sum/float64(n)) / 8)
		if n <= 256 {
			if pending != nil {
				pending.packed, pending.n = packed256, n
				pending.normalized = pctCount > 0
				pending.normalizedKeys = pctCount > 0
			} else {
				writePackedSpectrum(packed256, n-1, n-1, v[TransitionDimStart:SketchDimStart])
			}
		} else {
			if pending != nil {
				if packedDefer {
					pending.n = n
					pending.normalized = pctCount > 0
					pending.normalizedKeys = pctCount > 0
				} else {
					pending.n, pending.grams = 0, nil
				}
			}
			total := n - 1
			scale := 1.5 / float64(total)
			for k := range TransitionDimCount {
				val := float64(2*sumPos[k]-total) * scale
				v[TransitionDimStart+k] = float32(min(1.0, max(-1.0, val)))
			}
		}
	}
	if n > 2 {
		v[DimRepeatRunRatio] = clampScalar01(math.Max(float64(repeat)/float64(n-1), .75*float64(periodic)/float64(n-1)))
		v[DimTokenSwitchRate] = clampScalar01(float64(switches) / float64(n-1) * 1.4)
	}
	v[DimPayloadLenLog] = httpScalarLenLog[n]
	alpha := lower + upper
	symbols := n - digits - alpha
	if symbols > 0 {
		distinct := 0
		for _, sym := range [...]byte{'_', '-', '.', '~', '+', ':', '|', ',', '%', '/', '=', '&'} {
			if freq[sym] != 0 {
				distinct++
			}
		}
		v[DimSymbolRichness] = clampScalar01(float64(distinct) / float64(min(20, n)))
		v[DimSymbolDensity] = clampScalar01(float64(symbols) / float64(n))
	}
	if n >= 48 {
		v[DimEntropyJump] = computeLocalEntropyJump(raw)
	}
	if pctCount > 0 {
		v[DimURLEncodeDensity] = clamp01(float64(3*pctCount) / float64(n) * 1.5)
		v[DimNestedEncodeDepth] = 0.45
	}
	if structLike > 0 {
		v[DimStructuredLike] = structLike
		if structLike >= 0.85 {
			v[Dim2xSuppressCleanStruct] = 0.90
			if v[DimURLEncodeDensity] < 0.65 {
				v[DimNestedEncodeDepth] = 0
				v[DimURLEncodeDensity] *= 0.25
			}
		}
	}
	if alphaPairs > 0 {
		v[DimCaseFlipRate] = clampScalar01(float64(flips) / float64(alphaPairs) * 1.6)
	}
	ops := int(freq['-'] + freq['+'] + freq['.'] + freq['~'] + freq[':'] + freq['|'] + freq[','] + freq['%'] + freq['/'] + freq['='] + freq['&'])
	v[DimHeadTailDiverge] = scalarDivergence(n, headDigits, headOps, digits, ops)
	if digits == 0 || alpha > 0 || symbols > 1 {
		v[DimNumericPurity] = clamp01(.25 * float64(digits) / float64(n))
	} else {
		v[DimNumericPurity] = clamp01(.42 * float64(digits) / float64(n))
	}
	if alpha > 0 {
		v[DimAlphaIdentPurity] = clamp01(.35 * float64(alpha) / float64(n))
	}
}

// projectHTTPBrowserHeaderScalar computes the exact 0.0 ULP PVec2x prefix for
// an automaton-certified zero-effect printable ASCII browser header value
// (e.g. clean Mozilla/5.0 User-Agent or RFC 8941 Sec-CH-UA, 8 <= len <= 512,
// rawShape == false, HasDecoded == false, B64Len == 0, LexUnclosedQuote == false,
// LexBracketImb == 0).
func projectHTTPBrowserHeaderScalar(raw []byte, maxBracketNest, bracketImb, quotesDouble int, isSafeHTTPURL bool, structLike float32, v *PVec2x, pending *pendingSpectrum) {
	n := len(raw)
	half := n / 2
	var freq [128]uint16
	var seen, repeated [2]uint64
	var digits, lower, upper, vowels, flips, alphaPairs, switches, spaces int
	var headRoles, totalRoles [6]int
	var sumPos [TransitionDimCount]int
	var packed256 uint64
	var repeat, periodic int
	var history, gram uint32
	var prev uint8

	packedDefer := pending != nil && pending.packedKeyBytes != 0 && len(pending.grams) >= (n+3)/4
	if pending != nil && n > maxPendingScalar && !packedDefer {
		pending.grams = nil
	}
	delayGrams := pending != nil && pending.grams != nil && !packedDefer
	dst := (*[SketchDimCount]float32)(v[SketchDimStart : SketchDimStart+SketchDimCount])

	for base := 0; base < n; base += 255 {
		end := min(n, base+255)
		var chunkCount scalarCounts
		var chunkPacked uint64
		for i := base; i < end; i++ {
			b := raw[i]
			r := syntaxRoleLUT[b]
			totalRoles[r]++
			if i < half {
				headRoles[r]++
			}
			if b == ' ' {
				spaces++
			}
			freq[b]++
			k, bit := b>>6, uint64(1)<<(b&63)
			repeated[k] |= seen[k] & bit
			seen[k] |= bit
			a := asciiScalarSymbols[b]
			step := asciiScalarSteps[prev&15][a.class&15]
			prev = a.class
			chunkCount += a.counts + step.counts
			chunkPacked += step.spectrum
			if byte(history) == b {
				repeat++
			}
			if byte(history>>16) == b || (b == '.' && byte(history>>8) == '.') {
				periodic++
			}
			history = history<<8 | uint32(b)
			gram = gram<<8 | uint32(asciiLowerLUT[b])
			if packedDefer {
				if i&3 == 3 {
					pending.grams[i>>2] = gram
				}
			} else if i >= 2 {
				if delayGrams {
					pending.grams[i-2] = gram
				} else {
					if i >= 3 {
						sketchGram4(uint64(gram), dst)
					}
					sketchGram3(uint64(gram&0xffffff), dst)
				}
			}
		}
		digits += chunkCount.get(scDigits)
		lower += chunkCount.get(scLower)
		upper += chunkCount.get(scUpper)
		vowels += chunkCount.get(scVowels)
		flips += chunkCount.get(scFlips)
		alphaPairs += chunkCount.get(scAlphaPairs)
		switches += chunkCount.get(scSwitches)
		if n <= 256 {
			packed256 += chunkPacked
		} else {
			p := chunkPacked
			for k := range TransitionDimCount {
				sumPos[k] += int(byte(p))
				p >>= 8
			}
		}
	}

	if packedDefer {
		if (n-1)&3 != 3 {
			pending.grams[(n-1)>>2] = gram
		}
		pending.grams = pending.grams[:(n+3)/4]
	} else if !delayGrams && pending == nil {
		normalizeGram(dst)
	}

	var sum float64
	for j, mask := range repeated {
		for mask != 0 {
			at := j*64 + bits.TrailingZeros64(mask)
			sum += entropyCLog2CLUT[freq[at]]
			mask &= mask - 1
		}
	}
	v[DimShannonEntropy] = clampScalar01((entropyLog2LUT[n] - sum/float64(n)) / 8)
	if n <= 256 {
		if pending != nil {
			pending.packed, pending.n = packed256, n
		} else {
			writePackedSpectrum(packed256, n-1, n-1, v[TransitionDimStart:SketchDimStart])
		}
	} else {
		if pending != nil {
			if packedDefer {
				pending.n = n
			} else {
				pending.n, pending.grams = 0, nil
			}
		}
		total := n - 1
		scale := 1.5 / float64(total)
		for k := range TransitionDimCount {
			val := float64(2*sumPos[k]-total) * scale
			v[TransitionDimStart+k] = float32(min(1.0, max(-1.0, val)))
		}
	}

	v[DimRepeatRunRatio] = clampScalar01(math.Max(float64(repeat)/float64(n-1), .75*float64(periodic)/float64(n-1)))
	v[DimTokenSwitchRate] = clampScalar01(float64(switches) / float64(n-1) * 1.4)
	v[DimPayloadLenLog] = httpScalarLenLog[n]

	alpha := lower + upper
	symbols := n - digits - alpha - spaces
	if symbols > 0 {
		distinct := 0
		for b := byte(0x21); b < 0x7f; b++ {
			if freq[b] != 0 && !(b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z') {
				distinct++
			}
		}
		v[DimSymbolRichness] = clampScalar01(float64(distinct) / float64(min(20, n)))
		v[DimSymbolDensity] = clampScalar01(float64(symbols) / float64(n))
	}
	if n >= 48 {
		v[DimEntropyJump] = computeLocalEntropyJump(raw)
	}
	if alphaPairs > 0 {
		v[DimCaseFlipRate] = clampScalar01(float64(flips) / float64(alphaPairs) * 1.6)
	}
	if half >= 4 {
		var l1 float64
		headN, tailN := float64(half), float64(n-half)
		for r := 0; r < 6; r++ {
			l1 += math.Abs(float64(headRoles[r])/headN - float64(totalRoles[r]-headRoles[r])/tailN)
		}
		v[DimHeadTailDiverge] = clampScalar01(l1 * 0.5)
	}
	if digits == 0 || alpha > 0 || symbols > 1 {
		v[DimNumericPurity] = clamp01(.25 * float64(digits) / float64(n))
	} else {
		v[DimNumericPurity] = clamp01(.42 * float64(digits) / float64(n))
	}
	if alpha > 0 {
		v[DimAlphaIdentPurity] = clamp01(.35 * float64(alpha) / float64(n))
	}
	if quotesDouble > 0 {
		qScore := float64(quotesDouble) / math.Max(float64(n), 8.0) * 2.4
		if qScore > 0.42 {
			qScore = 0.42
		}
		v[DimQuoteImbalance] = clamp01(qScore)
	}
	if maxBracketNest > 0 || bracketImb > 0 {
		v[DimBracketNesting] = clamp01(float64(min(maxBracketNest, 4))*0.14 + float64(bracketImb)*0.28)
	}
	if isSafeHTTPURL {
		v[DimURIPathLike] = 0.96
		v[Dim2xSuppressSafeURI] = 0.92
	} else if freq['/'] >= 2 && spaces == 0 {
		v[DimURIPathLike] = 0.72
	}
	if structLike > 0 {
		v[DimStructuredLike] = structLike
		if structLike >= 0.85 {
			v[Dim2xSuppressCleanStruct] = 0.90
		}
	}
	if spaces != 0 {
		v[DimNaturalTextLike] = computeNaturalTextLike(n, true, 0, alpha, vowels, spaces, symbols)
		if v[DimQuoteImbalance] < .48 && v[DimNaturalTextLike] >= 0.68 && v[DimSymbolDensity] < 0.14 {
			raisePlainTextSuppression(v)
		}
	}
	if v[DimQuoteImbalance] < .48 && v[DimNaturalTextLike] >= 0.68 && v[DimSymbolDensity] < 0.14 {
		raisePlainTextSuppression(v)
	}
}
