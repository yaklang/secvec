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

// An all-letter UUID is valid. The shorter digest forms require at
// least one digit. Both constraints are resolved on the same transition.
var digestForms = fieldplan.CompileWireForms(fieldplan.HexWordPattern, fieldplan.LetterWordPattern)
var canonicalUUID = fieldplan.CompileWireForms(fieldplan.UUIDPattern)

var digestPresence = digestForms.CompilePresence(3)

func isStrictCleanUUIDOrHex(raw []byte) bool {
	return cleanDigest(raw, nil)
}

func cleanDigest(raw []byte, exact *[2]uint64) bool {
	switch len(raw) {
	case 36:
		return raw[8] == '-' && raw[13] == '-' && raw[18] == '-' && raw[23] == '-' && canonicalUUID.Classify(raw) != 0
	case 32, 40, 64:
		return digestPresence.Classify(raw, exact) == 1
	}
	return false
}

// Integer and fractional forms share their entire digit prefix. The
// decimal-only consumers deliberately ignore the fractional output.
var numberForms = fieldplan.CompileWireForms(`[+-]?[0-9]+`, `-?[0-9]+\.[0-9]{1,8}`)

const (
	integerForm uint64 = 1 << iota
	fractionForm
)

func isStrictCleanNumericScalar(raw []byte) bool {
	return len(raw) > 0 && len(raw) <= maxPendingDecimal && numberForms.Classify(raw)&integerForm != 0
}

func cleanNumberLiteral(raw []byte) bool {
	n := len(raw)
	if n == 0 || n > maxPendingDecimal {
		return false
	}
	shape := numberForms.Classify(raw)
	return shape&integerForm != 0 || n <= 20 && shape&fractionForm != 0
}

func admitsIdentifier(raw []byte, eng *payloadRulesEngine, lettersOnly bool) bool {
	n := len(raw)
	if n == 0 || n > 23 || raw[0] == '-' {
		return false
	}
	if n >= 8 && raw[0] == 'P' && (raw[1] == 'D' || raw[1] == 'H') {
		return false
	}
	tags, hits, word := eng.identifierWords.MatchWord(raw)
	return word && hits == 0 && tags&wordHasLetter != 0 && (!lettersOnly || tags&wordNonAlpha == 0)
}

func isStrictCleanAlphaIdent(raw []byte, eng *payloadRulesEngine) bool {
	return admitsIdentifier(raw, eng, false)
}

func hasRawOrDecFlag(sc *ragel.Scratch, hasDec bool, f ragel.FlagID) bool {
	if sc.TrackHasFlag(ragel.TrackRaw, f) {
		return true
	}
	return hasDec && sc.TrackHasFlag(ragel.TrackDecoded, f)
}

const maxEmbedChains = 64

var (
	zeroEmbedChainScores [maxEmbedChains]float32
	zeroEmbedBigram      [ragel.MaxCategories][ragel.MaxCategories]uint16
)

// The streaming detector still has a segment-specific evidence consumer.
// It can only project the committed interval. Window selection belongs to
// the column plan and cannot be requested at this boundary.
func projectScannedSegment(
	eng *payloadRulesEngine,
	ws *embedWorkspace,
	whole int,
	seg []byte,
	sp SegmentSpan,
	profile SensitivityProfile,
	docUnclosedQuote bool,
	docBracketImb int,
	outSum *segmentSummary,
	v2 *PVec2x,
) (primitives bool) {
	ws.witness.ready, ws.witness.morphologyOnly = false, false
	outSum.serializedContent = 0
	outSum.benignSerialized = false
	if len(seg) == 0 {
		return false
	}
	q := vectorFrame{frameInputs: frameInputs{profile: profile, whole: whole, segment: len(seg), unclosed: docUnclosedQuote, imbalance: docBracketImb}}
	in := eng.chainInput(&ws.sc.Stats, ws.sc.Actions())
	q.scores, q.pairs = q.prepare(&in, &ws.cv, sp, outSum, ws.docOuterJSON, false, &ws.operators)
	var wire *fieldProjections
	st := &ws.sc.Stats
	pi := eng.primitiveInput(ws)
	q.width = len(seg)
	if q.coordinates(&pi, &eng.slots, rawHistogramEntropy(ws.sc, q.width), outSum, v2, nil) {
		n := q.width
		if st.BytesTotal == n && !mayHaveGhostBits(st.RawByteMask) {
			if cm, ok := wire.literals(ws.sc, ragel.TrackRaw, len(seg)).classicalView(seg, 0, st.RawByteMask, n, true, classicalExclusions(ws.sc.Actions(), ragel.TrackRaw, &eng.flags), wire); !ok && cm.serialized == 0 {
				ws.witness = segmentWitness{ready: true, decodedReady: true}
			}
		}
		return false
	}
	if q.wantsWitness(outSum) {
		collectSegmentWitness(&ws.witness, seg, ws.sc, &eng.flags, wire)
		q.consumeWitness(&ws.witness, v2, outSum, st)
	}
	doc := q.documentScores(&pi, outSum, v2)
	return q.finish(&pi, &eng.slots, doc, outSum, v2, nil)
}

var nonScalarBytes = func() [4]uint64 {
	m := ragel.BuildByteSetMask("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_+-")
	for i := range m {
		m[i] = ^m[i]
	}
	return m
}()

func projectSpectrum(v *PVec2x, st *ragel.StreamStats, n int, bg *[ragel.MaxCategories][ragel.MaxCategories]uint16,
	normalized bool, base64 *[SketchDimCount]float32, pending *pendingSpectrum) {
	// The HTTP selector can reject a candidate using the other
	// coordinates. Never let the local merged bigram array escape.
	if pending != nil && bg == nil {
		pending.n, pending.normalized, pending.merge = n, normalized, base64 != nil
		return
	}
	if n > 1 {
		projectSyntaxSpectrum(&st.Trans, n-1, bg, v[TransitionDimStart:SketchDimStart])
	}
	projectViewSketch(v, st, normalized, base64, pending)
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
	if pending == nil || !pending.deferred.Write((*[SketchDimCount]float32)(v2[SketchDimStart:]), decViewActive) {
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
}

var hadamard36ColMask [36]uint8
var hadamard36Packed [36]uint64

func init() {
	masks := fieldplan.TransitionMasks()
	for t := 0; t < 36; t++ {
		var m uint8
		bit := uint64(1) << uint(t)
		for k := 0; k < TransitionDimCount; k++ {
			if masks[k]&bit != 0 {
				m |= uint8(1) << uint(k)
				hadamard36Packed[t] |= uint64(1) << uint(8*k)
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
	scale := 1.5 / float64(maxInt(totalByteTrans, 1))

	var opTotal int
	var nzIdx [NumOperatorCats * NumOperatorCats]uint8
	var nzScaled [NumOperatorCats * NumOperatorCats]float64
	nNZ := 0
	if opBigram != nil {
		for r := 0; r < NumOperatorCats; r++ {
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

// A region may have computed entropy with its histogram. Older scanners
// and arbitrary spans still use the same ordered sparse reduction.
func rawHistogramEntropy(sc *ragel.Scratch, n int) float64 {
	st := &sc.Stats
	if n == st.BytesTotal {
		if q, ok := any(sc).(interface{ CachedRawEntropy() (float64, bool) }); ok {
			if h, valid := q.CachedRawEntropy(); valid {
				return h
			}
		}
	}
	return shannonEntropyMasked(&st.Freq, &st.RawByteMask, n)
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

// A hash bit selects the sign of a positive gram weight.
func signedGram(weight float32, bit uint64) float32 {
	return math.Float32frombits(math.Float32bits(weight) | uint32(bit)<<31)
}

func sketchGram3(g uint64, dst *[SketchDimCount]float32) {
	h := (g ^ 0x517cc1b727220a95) * 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	dst[int(h%SketchDimCount)] += signedGram(1, h>>5)
}

func sketchGram4(g uint64, dst *[SketchDimCount]float32) {
	h := (g ^ 0x9e3779b97f4a7c15) * 0x94d049bb133111eb
	h ^= h >> 29
	dst[int(h%SketchDimCount)] += signedGram(.75, h>>6)
}

func shortGram(gram uint32, n int, dst *[SketchDimCount]float32) {
	if n == 0 {
		return
	}
	h := uint64(0x9e3779b97f4a7c15)
	if n > 1 {
		h = (h ^ uint64(gram>>8)) * 0xbf58476d1ce4e5b9
	}
	h = (h ^ uint64(byte(gram))) * 0xbf58476d1ce4e5b9
	dst[int(h%SketchDimCount)] = signedGram(1, h>>4)
}

// Keep the fixed-width 3/4-gram order identical to the scalar path.
func fillNgramSketch12(buf []byte, dst *[SketchDimCount]float32) {
	*dst = [SketchDimCount]float32{}
	var gram uint32
	for i, b := range buf {
		gram = gram<<8 | uint32(asciiLowerLUT[b])
		if i >= 2 {
			if i >= 3 {
				sketchGram4(uint64(gram), dst)
			}
			sketchGram3(uint64(gram&0xffffff), dst)
		}
	}
	if len(buf) < 3 {
		shortGram(gram, len(buf), dst)
	} else {
		normalizeGram(dst)
	}
}
