package secvec

import (
	"math"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

var syntaxRoleLUT = fieldplan.SyntaxRoles()

func syntaxRole(b byte) int {
	return int(syntaxRoleLUT[b])
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

var (
	maskFormKVInvalid     = ragel.BuildByteSetMask(" \n\r\t<>'\"")
	maskSingleKVInvalid   = ragel.BuildByteSetMask(" \n\r\t<>'\"`;|$(){}/\\")
	maskAngleBrackets     = ragel.BuildByteSetMask("<>")
	maskURISlashInvalid   = ragel.BuildByteSetMask("<>{}\n\r")
	maskNewlines          = ragel.BuildByteSetMask("\n\r")
	maskNginxBlockInvalid = ragel.BuildByteSetMask("'\"`$|&")
	maskSpaceDirInvalid   = ragel.BuildByteSetMask(";|&><$`'\"(){}=?")
	maskSuriHeadInvalid   = ragel.BuildByteSetMask(";|`&\r\n")
	maskYaraHeadInvalid   = ragel.BuildByteSetMask(";|`$'\"<>")

	maskApostropheInvalid    = ragel.BuildByteSetMask("=;|`$<>")
	maskEmailTSInvalid       = ragel.BuildByteSetMask("'\"<>()[]{};|\\")
	maskDecNatInvalid        = ragel.BuildByteSetMask("<>{}[]|;$`'")
	maskProseExploitSyms     = ragel.BuildByteSetMask("'\"`;|$<>\\{}")
	maskCleanURIInvalid      = ragel.BuildByteSetMask("'\"();*, \t\r\n")
	maskXSSPseudoInvalid     = ragel.BuildByteSetMask("()<>=;`'\"%\\{}")
	maskSystemdInvalid       = ragel.BuildByteSetMask(";|`")
	maskDecCleanProseInvalid = ragel.BuildByteSetMask("<>{}[]|;$`'\"\\")
	maskSafeURIInvalid       = ragel.BuildByteSetMask("<>'`|")
	maskQuotesSingleDouble   = ragel.BuildByteSetMask("'\"")
	maskPHPSubshell          = ragel.BuildByteSetMask("$(")
	maskShellDelims5         = ragel.BuildByteSetMask(";|&`$")
	maskSSTIExprChars        = ragel.BuildByteSetMask("*_")
)

// EmbedPayloadString computes the 64-dimensional PVec for a string input.
func EmbedPayloadString(s string) PVec {
	return EmbedPayload([]byte(s))
}

// EmbedPayload2xString computes the 128-dimensional PVec2x for a bare payload string.
func EmbedPayload2xString(s string) PVec2x {
	return EmbedPayload2x([]byte(s))
}

// EmbedPayload4x computes the 256-dimensional PVec4x for a bare payload
// ([0..127] == EmbedPayload2x(raw), [128..191] = 0 transport mask, [192..255] = 64d wide multi-scale sketch).
func EmbedPayload4x(raw []byte) PVec4x {
	return payloadWide(raw)
}

// EmbedPayload4xString computes the 256-dimensional PVec4x for a bare payload string.
func EmbedPayload4xString(s string) PVec4x {
	return EmbedPayload4x([]byte(s))
}

// EmbedPayload computes the 64-dimensional explainable PVec for raw bytes.
// Guaranteed bit-identical to EmbedPayload2x(raw).ToPVec() across all payload sizes.
// All array and batch embedding entry points mark an unavailable row with
// -1 in every position. Use PayloadVectorAvailable or EmbedPayloadInto to
// check completion before supplying these arrays to external models.
func EmbedPayload(raw []byte) PVec {
	return payloadPrefix(raw, SensitivityBalanced)
}

// EmbedPayload2x computes the 128-dimensional PVec2x for a standalone payload
// under SensitivityBalanced (no HTTP context: d[88] has_http_ctx == 0).
func EmbedPayload2x(raw []byte) PVec2x {
	return EmbedPayloadWithProfile(raw, SensitivityBalanced)
}

// EmbedPayload2xBatch computes 128-dimensional PVec2x vectors for a batch of standalone payloads
// under SensitivityBalanced, reusing one field cursor for the entire batch.
// Each input commits its own statistics and action state before the next row.
//
// If cap(out) >= len(inputs), results are written directly into out[:len(inputs)] with 0 heap allocations
// and that slice is returned; otherwise a new []PVec2x of length len(inputs) is allocated and returned.
// Every element out[i] is IEEE-754 bit-identical (0.0 ULP) to EmbedPayload2x(inputs[i]).
func EmbedPayload2xBatch(inputs [][]byte, out []PVec2x) []PVec2x {
	return EmbedPayload2xBatchWithProfile(inputs, SensitivityBalanced, out)
}

// EmbedPayload2xBatchWithProfile computes 128-dimensional PVec2x vectors for inputs under profile,
// bit-identical to EmbedPayloadWithProfile on each independent input.
func EmbedPayload2xBatchWithProfile(inputs [][]byte, profile SensitivityProfile, out []PVec2x) []PVec2x {
	return projectRows(inputs, profile, out, func(v PVec2x) PVec2x { return v })
}

// EmbedPayloadBatch computes 64-dimensional PVec vectors for a batch of standalone payloads,
// guaranteed bit-identical to EmbedPayload(inputs[i]) (and EmbedPayload2x(inputs[i]).ToPVec()).
func EmbedPayloadBatch(inputs [][]byte, out []PVec) []PVec {
	return projectRows(inputs, SensitivityBalanced, out, PVec2x.ToPVec)
}

const maxEmbedChains = 64

var (
	zeroEmbedChainScores [maxEmbedChains]float32
	zeroEmbedBigram      [ragel.MaxCategories][ragel.MaxCategories]uint16
)

var nonScalarBytes = func() [4]uint64 {
	m := ragel.BuildByteSetMask("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_+-")
	for i := range m {
		m[i] = ^m[i]
	}
	return m
}()

func projectSpectrum(v *PVec2x, st *ragel.StreamStats, n int, bg *[ragel.MaxCategories][ragel.MaxCategories]uint16,
	normalized bool, base64 *[SketchDimCount]float32, pending *pendingSpectrum) {
	projectSpectrumDeferred(v, st, n, bg, normalized, base64, pending, ragel.DeferredSketch12{}, false, nil)
}

func projectSpectrumDeferred(v *PVec2x, st *ragel.StreamStats, n int, bg *[ragel.MaxCategories][ragel.MaxCategories]uint16,
	normalized bool, base64 *[SketchDimCount]float32, pending *pendingSpectrum, deferred ragel.DeferredSketch12, delay bool, sketchDst *[SketchDimCount]float32) bool {
	// The HTTP selector can reject a candidate using the other
	// coordinates. Never let the local merged bigram array escape.
	if pending != nil && bg == nil {
		pending.n, pending.normalized, pending.merge = n, normalized, base64 != nil
		return false
	}
	if n > 1 {
		projectSyntaxSpectrum(&st.Trans, n-1, bg, v[TransitionDimStart:SketchDimStart])
	}
	return projectViewSketchDeferred(v, st, normalized, base64, pending, deferred, delay, sketchDst)
}

func (p *pendingSpectrum) finish(v *PVec2x, st *ragel.StreamStats) {
	n := p.n
	if st == nil {
		p.finishScalar(v[:])
		p.n = 0
		return
	}
	p.n = 0
	if n > 1 {
		projectSyntaxSpectrum(&st.Trans, n-1, nil, v[TransitionDimStart:SketchDimStart])
	}
	var base64 *[SketchDimCount]float32
	if p.merge {
		base64 = &st.B64Sketch12
	}
	projectViewSketch(v, st, p.normalized, base64, p)
}

func projectViewSketch(v2 *PVec2x, st *ragel.StreamStats, decViewActive bool, b64Sk *[SketchDimCount]float32, pending *pendingSpectrum) {
	projectViewSketchDeferred(v2, st, decViewActive, b64Sk, pending, ragel.DeferredSketch12{}, false, nil)
}

func projectViewSketchDeferred(v2 *PVec2x, st *ragel.StreamStats, decViewActive bool, b64Sk *[SketchDimCount]float32, pending *pendingSpectrum, deferred ragel.DeferredSketch12, delay bool, sketchDst *[SketchDimCount]float32) bool {
	if delay && pending == nil && !decViewActive && b64Sk == nil && deferred.Matches(false) {
		if _, skLen, _ := deferred.KeyRef(); skLen > 0 {
			return true
		}
	}
	wrote := false
	if pending != nil {
		if pending.deferred.Write(&pending.sketchTmp, decViewActive) {
			copy(v2[SketchDimStart:SketchDimStart+SketchDimCount], pending.sketchTmp[:])
			wrote = true
		}
	} else if !decViewActive && sketchDst != nil {
		if deferred.Write(sketchDst, false) {
			copy(v2[SketchDimStart:SketchDimStart+SketchDimCount], sketchDst[:])
			wrote = true
		}
	}
	if !wrote {
		view := &st.RawSketch12
		if decViewActive {
			view = &st.NormSketch12
		}
		copy(v2[SketchDimStart:SketchDimStart+SketchDimCount], view[:])
	}
	if b64Sk != nil {
		var normSq float64
		for i := 0; i < SketchDimCount; i++ {
			merged := v2[SketchDimStart+i] + 0.6*b64Sk[i]
			v2[SketchDimStart+i] = merged
			normSq += float64(merged * merged)
		}
		if normSq > 1e-12 {
			inv := float32(1.0 / math.Sqrt(normSq))
			for i := 0; i < SketchDimCount; i++ {
				v2[SketchDimStart+i] *= inv
			}
		}
	}
	return false
}

var hadamard36ColMask [36]uint8
var hadamard36Packed [36]uint64
var hadamard36PackedLo [36]uint64
var hadamard36PackedHi [36]uint64

func init() {
	masks := fieldplan.TransitionMasks()
	for t := 0; t < 36; t++ {
		var m uint8
		bit := uint64(1) << uint(t)
		for k := 0; k < TransitionDimCount; k++ {
			if masks[k]&bit != 0 {
				m |= uint8(1) << uint(k)
				hadamard36Packed[t] |= uint64(1) << uint(8*k)
				if k < 4 {
					hadamard36PackedLo[t] |= uint64(1) << uint(16*k)
				} else {
					hadamard36PackedHi[t] |= uint64(1) << uint(16*(k-4))
				}
			}
		}
		hadamard36ColMask[t] = m
	}
}

func projectSyntaxSpectrum(trans *[36]int, totalByteTrans int, opBigram *[ragel.MaxCategories][ragel.MaxCategories]uint16, dst []float32) {
	// Every row of fieldplan.TransitionMasks() has exactly 18 +1s and 18 -1s (zero-sum), so the
	// -1/36 centering constant cancels identically:
	//   sum_t s_{k,t} * (trans[t]/T - 1/36) == (2*sum_{t:s=+1} trans[t] - sum_t trans[t]) / T.
	// Each byte lane sums the positive columns of one row. For short
	// inputs the total fits in a byte, so lanes cannot carry into one
	// another. Keep operator projection and large inputs on the full path.
	if opBigram == nil && totalByteTrans <= 255 {
		var packed uint64
		sum := 0
		for i := range trans {
			packed += hadamard36Packed[i] * uint64(trans[i])
			sum += trans[i]
		}
		if uint(sum) <= 255 {
			writePackedSpectrum(packed, sum, totalByteTrans, dst)
			return
		}
	}
	var sumPos [TransitionDimCount]int
	sumAll := 0
	if totalByteTrans <= 65535 {
		var lo, hi uint64
		for i := range trans {
			c := uint64(trans[i])
			lo += hadamard36PackedLo[i] * c
			hi += hadamard36PackedHi[i] * c
			sumAll += int(c)
		}
		if uint(sumAll) <= 65535 {
			sumPos[0] = int(lo & 0xffff)
			sumPos[1] = int((lo >> 16) & 0xffff)
			sumPos[2] = int((lo >> 32) & 0xffff)
			sumPos[3] = int((lo >> 48) & 0xffff)
			sumPos[4] = int(hi & 0xffff)
			sumPos[5] = int((hi >> 16) & 0xffff)
			sumPos[6] = int((hi >> 32) & 0xffff)
			sumPos[7] = int((hi >> 48) & 0xffff)
			goto transDone
		}
		sumAll = 0
	}
	for t := 0; t < 36; t++ {
		c := trans[t]
		if c == 0 {
			continue
		}
		sumAll += c
		m := hadamard36ColMask[t]
		if m&0x01 != 0 {
			sumPos[0] += c
		}
		if m&0x02 != 0 {
			sumPos[1] += c
		}
		if m&0x04 != 0 {
			sumPos[2] += c
		}
		if m&0x08 != 0 {
			sumPos[3] += c
		}
		if m&0x10 != 0 {
			sumPos[4] += c
		}
		if m&0x20 != 0 {
			sumPos[5] += c
		}
		if m&0x40 != 0 {
			sumPos[6] += c
		}
		if m&0x80 != 0 {
			sumPos[7] += c
		}
	}
transDone:
	scale := 1.5 / float64(maxInt(totalByteTrans, 1))

	var opTotal int
	var nzIdx [NumOperatorCats * NumOperatorCats]uint8
	var nzScaled [NumOperatorCats * NumOperatorCats]float64
	nNZ := 0
	if opBigram != nil {
		var zeroRow [ragel.MaxCategories]uint16
		for r := 0; r < NumOperatorCats; r++ {
			if opBigram[r] == zeroRow {
				continue
			}
			for c := 0; c < NumOperatorCats; c++ {
				cnt := opBigram[r][c]
				if cnt != 0 {
					opTotal += int(cnt)
					nzIdx[nNZ] = uint8((r*NumOperatorCats + c) & 15)
					nzScaled[nNZ] = float64(cnt)
					nNZ++
				}
			}
		}
		if opTotal > 0 {
			invOp := 1.0 / float64(opTotal)
			for j := 0; j < nNZ; j++ {
				nzScaled[j] *= invOp
			}
		}
	}

	if opTotal == 0 {
		for k := 0; k < TransitionDimCount; k++ {
			val := float64(2*sumPos[k]-sumAll) * scale
			if val < -1 {
				val = -1
			} else if val > 1 {
				val = 1
			}
			dst[k] = float32(val)
		}
		return
	}

	for k := 0; k < TransitionDimCount; k++ {
		val := float64(2*sumPos[k]-sumAll) * scale
		row := uint8(k + 1)
		var opAcc float64
		for j := 0; j < nNZ; j++ {
			v := row & nzIdx[j]
			v ^= v >> 2
			v ^= v >> 1
			if (v & 1) != 0 {
				opAcc -= nzScaled[j]
			} else {
				opAcc += nzScaled[j]
			}
		}
		val = 0.78*val + 0.35*opAcc
		if val < -1 {
			val = -1
		} else if val > 1 {
			val = 1
		}
		dst[k] = float32(val)
	}
}

// Necessary O(1) byte-presence masks for non-zero regexDefCoreLexer and configLogCoreLexer scores.
var (
	maskRegexRuleCand = ragel.BuildByteSetMask("^/\\[(:")
	maskCfgLogCand    = ragel.BuildByteSetMask("\n\r\\:=[")
)

// Necessary conditions for the standalone regex and log lexers. A regular
// URL or a key/value pair often contains '/', ':' and '=' without any
// possible document syntax. Keep the escaped lexer unless both tracks
// have reached an unconditional rejection.
var (
	classSyntax = ragel.BuildByteSetMask("*+?{")
	slashSyntax = ragel.BuildByteSetMask("^[$*+?{|")
)

func possibleSpaceOverflowStats(n, maxWSRun int) bool {
	return n > configLogByteLimit+configPendingSpace || maxWSRun > configPendingSpace
}

// IsBenignRegexOrRulePayload reports whether s is a well-formed, non-threat regular expression
// pattern (PCRE/RE2/JS/JSON-Schema) or defensive WAF/Suricata/ModSecurity/YARA rule signature.
func IsBenignRegexOrRulePayload(s string) bool {
	if len(s) < 4 {
		return false
	}
	return (regexDefTrackState{}).evalString(s) >= 80
}

// IsBenignConfigOrLogBlock reports whether s is a clean, non-threat configuration block
// (INI/TOML/YAML/Nginx/.conf), structured application/access log block, or operational text block.
func IsBenignConfigOrLogBlock(s string) bool {
	if len(s) < 24 {
		return false
	}
	return (configLogTrackState{}).evalString(s) >= 80
}

var (
	entropyLog2LUT   [4097]float64
	entropyCLog2CLUT [4097]float64
)

func init() {
	for i := 1; i < len(entropyLog2LUT); i++ {
		l := math.Log2(float64(i))
		entropyLog2LUT[i] = l
		entropyCLog2CLUT[i] = float64(i) * l
	}
}

func shannonEntropyMasked(freq *[256]uint16, mask *[4]uint64, total int) float64 {
	if total <= 1 {
		return 0
	}
	var sum float64
	// Every count is bounded by total. Keep the same byte order as the
	// long-field loop, using the zero entries for counts 0 and 1.
	const short = len(entropyCLog2CLUT) - 1 // 4096
	if total < short {
		for w, m := range mask {
			for ; m != 0; m &= m - 1 {
				c := freq[uint8(w<<6|bits.TrailingZeros64(m))]
				sum += entropyCLog2CLUT[int(c)&(short-1)]
			}
		}
		return max(0, entropyLog2LUT[total]-sum/float64(total))
	}
	for w := 0; w < 4; w++ {
		base := w << 6
		for m := mask[w]; m != 0; {
			bit := bits.TrailingZeros64(m)
			m &= m - 1
			c := int(freq[base|bit])
			if c <= 1 {
				continue
			}
			if c < len(entropyCLog2CLUT) {
				sum += entropyCLog2CLUT[c]
			} else {
				fc := float64(c)
				sum += fc * math.Log2(fc)
			}
		}
	}
	var log2Tot float64
	if total < len(entropyLog2LUT) {
		log2Tot = entropyLog2LUT[total]
	} else {
		log2Tot = math.Log2(float64(total))
	}
	h := log2Tot - sum/float64(total)
	if h < 0 {
		return 0
	}
	return h
}

func shannonEntropy(freq *[256]uint16, total int) float64 {
	if total <= 1 {
		return 0
	}
	var sum float64
	for i := 0; i < 256; i++ {
		c := int(freq[i])
		if c <= 1 {
			continue
		}
		if c < len(entropyCLog2CLUT) {
			sum += entropyCLog2CLUT[c]
		} else {
			fc := float64(c)
			sum += fc * math.Log2(fc)
		}
	}
	var log2Tot float64
	if total < len(entropyLog2LUT) {
		log2Tot = entropyLog2LUT[total]
	} else {
		log2Tot = math.Log2(float64(total))
	}
	h := log2Tot - sum/float64(total)
	if h < 0 {
		return 0
	}
	return h
}
