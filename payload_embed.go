package secvec

import (
	"math"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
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

var syntaxRoleLUT [256]uint8

func syntaxRole(b byte) int {
	return int(syntaxRoleLUT[b])
}

func clamp01(x float64) float32 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	return float32(x)
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

var (
	maskFormKVInvalid        = ragel.BuildByteSetMask(" \n\r\t<>'\"")
	maskSingleKVInvalid      = ragel.BuildByteSetMask(" \n\r\t<>'\"`;|$(){}/\\")
	maskAngleBrackets        = ragel.BuildByteSetMask("<>")
	maskURISlashInvalid      = ragel.BuildByteSetMask("<>{}\n\r")
	maskNewlines             = ragel.BuildByteSetMask("\n\r")
	maskNginxBlockInvalid    = ragel.BuildByteSetMask("'\"`$|&")
	maskSpaceDirInvalid      = ragel.BuildByteSetMask(";|&><$`'\"(){}=?")
	maskSuriHeadInvalid      = ragel.BuildByteSetMask(";|`&\r\n")
	maskYaraHeadInvalid      = ragel.BuildByteSetMask(";|`$'\"<>")
	maskURISlugInvalid       = ragel.BuildByteSetMask(" \t\r\n<>'\"")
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
	p2 := EmbedPayload2x(raw)
	return Upgrade2xWithWire(p2, nil, raw)
}

// EmbedPayload4xString computes the 256-dimensional PVec4x for a bare payload string.
func EmbedPayload4xString(s string) PVec4x {
	return EmbedPayload4x([]byte(s))
}

// EmbedPayload computes the 64-dimensional explainable PVec for raw bytes.
// Guaranteed bit-identical to EmbedPayload2x(raw).ToPVec() across all payload sizes.
func EmbedPayload(raw []byte) PVec {
	return EmbedPayloadWithProfile(raw, SensitivityBalanced).ToPVec()
}

// EmbedPayload2x computes the 128-dimensional PVec2x for a standalone payload
// under SensitivityBalanced (no HTTP context: d[88] has_http_ctx == 0).
func EmbedPayload2x(raw []byte) PVec2x {
	return EmbedPayloadWithProfile(raw, SensitivityBalanced)
}

type batchSegItem struct {
	idx        int
	unclosedQ  bool
	bracketImb int
}

// EmbedPayload2xBatch computes 128-dimensional PVec2x vectors for a batch of standalone payloads
// under SensitivityBalanced, coalescing up to 8 C99-eligible non-scalar payloads into a single CGO
// ScanStreamBatch call while evaluating clean numeric/UUID/hex/identifier scalars in pure Go (0 CGO).
//
// If cap(out) >= len(inputs), results are written directly into out[:len(inputs)] with 0 heap allocations
// and that slice is returned; otherwise a new []PVec2x of length len(inputs) is allocated and returned.
// Every element out[i] is IEEE-754 bit-identical (0.0 ULP) to EmbedPayload2x(inputs[i]).
func EmbedPayload2xBatch(inputs [][]byte, out []PVec2x) []PVec2x {
	return EmbedPayload2xBatchWithProfile(inputs, SensitivityBalanced, out)
}

// EmbedPayload2xBatchWithProfile computes 128-dimensional PVec2x vectors for inputs under profile,
// amortizing CGO runtime transitions via 8-way ScanStreamBatch while guaranteeing bit-exact identity
// with EmbedPayloadWithProfile(inputs[i], profile) across all payload sizes and shapes.
func EmbedPayload2xBatchWithProfile(inputs [][]byte, profile SensitivityProfile, out []PVec2x) []PVec2x {
	return embedPayload2xBatch(inputs, profile, out, nil, nil)
}

func embedPayload2xBatch(inputs [][]byte, profile SensitivityProfile, out []PVec2x, owned *embedBatchWorkspace, httpBatch *httpParamBatch) []PVec2x {
	n := len(inputs)
	if n == 0 {
		if out == nil {
			return nil
		}
		return out[:0]
	}
	var dst []PVec2x
	if cap(out) >= n {
		dst = out[:n]
	} else {
		dst = make([]PVec2x, n)
	}

	var (
		eng        *payloadRulesEngine
		bws        = owned
		shortData  [embedBatchChunk][]byte
		shortItems [embedBatchChunk]batchSegItem
		shortCnt   int
		midData    [embedBatchChunk][]byte
		midItems   [embedBatchChunk]batchSegItem
		midCnt     int
	)
	defer func() {
		if owned == nil && bws != nil {
			eng.releaseBatchWorkspace(bws)
		}
	}()

	flushChunk := func(chunkData [][]byte, chunkItems []batchSegItem, skipSubs uint64) {
		cnt := len(chunkData)
		if cnt == 0 {
			return
		}
		if httpBatch != nil {
			httpBatch.stats.PayloadBatches++
			httpBatch.stats.BatchedFields += cnt
		}
		if bws == nil {
			bws = eng.acquireBatchWorkspace(cnt)
		} else {
			bws.ensure(eng, cnt)
		}
		opts := ragel.StreamOptions{
			EnableInlineDecode:    true,
			MaxDecodeBytes:        8192,
			EnableBase64Peek:      true,
			CollectMorphology:     true,
			RoleLUT:               &syntaxRoleLUT,
			EnableWindowEntropy:   true,
			EnableSketch12:        true,
			SkipSubMachines:       skipSubs,
			SkipLegacyMaterialize: true,
		}
		_ = eng.prog.ScanStreamBatch(chunkData, 0, opts, bws.scPtrs[:cnt])
		for k := 0; k < cnt; k++ {
			ws := bws.ws[k]
			if httpBatch != nil && httpBatch.views != nil {
				httpBatch.views.fields[chunkItems[k].idx].capture(ws.sc)
			}
			raw := chunkData[k]
			sp := SegmentSpan{Start: 0, End: len(raw), Kind: SegKindPlain}
			var sum segmentSummary
			_ = summarizePreScannedSegment(eng, ws, raw, sp, 0, &sum)
			v2 := evaluatePreScannedSegmentVector(
				eng, ws, raw, raw, sp, profile,
				chunkItems[k].unclosedQ, chunkItems[k].bracketImb,
				true, false, &sum,
			)
			finalizeSingleSegmentGenre(&v2, &sum, profile)
			dst[chunkItems[k].idx] = v2
		}
	}

	for i := 0; i < n; i++ {
		raw := inputs[i]
		if httpBatch != nil {
			httpBatch.stats.InputFields++
			httpBatch.stats.PayloadBytes += len(raw)
		}
		if len(raw) == 0 {
			dst[i] = PVec2x{}
			continue
		}
		if len(raw) <= 64 {
			if len(raw) <= 24 && isStrictCleanNumericScalar(raw) {
				dst[i] = embedFastCleanNumeric(raw)
				continue
			}
			if isStrictCleanUUIDOrHex(raw) {
				dst[i] = embedFastCleanUUIDOrHex(raw)
				continue
			}
		}
		if eng == nil {
			eng = getRulesEngine()
		}
		if len(raw) <= 23 && isStrictCleanAlphaIdent(raw, eng) {
			dst[i] = embedFastCleanAlphaIdent(raw)
			continue
		}
		if len(raw) <= singleSegmentFastThreshold {
			hasFences, unclosedQ, bImb := fastInspectShortSegment(raw)
			if !hasFences {
				if len(raw) <= 512 {
					shortData[shortCnt] = raw
					shortItems[shortCnt] = batchSegItem{idx: i, unclosedQ: unclosedQ, bracketImb: bImb}
					shortCnt++
					if shortCnt == embedBatchChunk {
						skipShort := (uint64(1) << eng.subs.regexDef) | (uint64(1) << eng.subs.configLog)
						flushChunk(shortData[:shortCnt], shortItems[:shortCnt], skipShort)
						shortCnt = 0
					}
				} else {
					midData[midCnt] = raw
					midItems[midCnt] = batchSegItem{idx: i, unclosedQ: unclosedQ, bracketImb: bImb}
					midCnt++
					if midCnt == embedBatchChunk {
						skipMid := (uint64(1) << eng.subs.regexDef) | (uint64(1) << eng.subs.configLog) |
							(uint64(1) << eng.subs.uriRedir) | (uint64(1) << eng.subs.shortShellTail)
						flushChunk(midData[:midCnt], midItems[:midCnt], skipMid)
						midCnt = 0
					}
				}
				continue
			}
		}
		if httpBatch != nil {
			httpBatch.stats.ScalarFields++
			if httpBatch.views != nil {
				httpBatch.views.fields[i].noTrack = true
			}
		}
		dst[i] = EmbedPayloadWithProfile(raw, profile)
	}

	if shortCnt > 0 {
		skipShort := (uint64(1) << eng.subs.regexDef) | (uint64(1) << eng.subs.configLog)
		flushChunk(shortData[:shortCnt], shortItems[:shortCnt], skipShort)
	}
	if midCnt > 0 {
		skipMid := (uint64(1) << eng.subs.regexDef) | (uint64(1) << eng.subs.configLog) |
			(uint64(1) << eng.subs.uriRedir) | (uint64(1) << eng.subs.shortShellTail)
		flushChunk(midData[:midCnt], midItems[:midCnt], skipMid)
	}
	return dst
}

// EmbedPayloadBatch computes 64-dimensional PVec vectors for a batch of standalone payloads,
// guaranteed bit-identical to EmbedPayload(inputs[i]) (and EmbedPayload2x(inputs[i]).ToPVec()).
func EmbedPayloadBatch(inputs [][]byte, out []PVec) []PVec {
	n := len(inputs)
	if n == 0 {
		if out == nil {
			return nil
		}
		return out[:0]
	}
	var dst []PVec
	if cap(out) >= n {
		dst = out[:n]
	} else {
		dst = make([]PVec, n)
	}
	var buf2x [embedBatchChunk]PVec2x
	for off := 0; off < n; off += embedBatchChunk {
		end := off + embedBatchChunk
		if end > n {
			end = n
		}
		chunk := EmbedPayload2xBatch(inputs[off:end], buf2x[:end-off])
		for k := 0; k < len(chunk); k++ {
			dst[off+k] = chunk[k].ToPVec()
		}
	}
	return dst
}

// isStrictCleanUUIDOrHex identifies canonical 36-byte UUIDs (8-4-4-4-12) and pure 32/40/64-byte
// hex digests (MD5 / SHA-1 / SHA-256) so FastScalarGate scalars bypass CGO completely.
func isStrictCleanUUIDOrHex(raw []byte) bool {
	n := len(raw)
	switch n {
	case 36:
		if raw[8] != '-' || raw[13] != '-' || raw[18] != '-' || raw[23] != '-' {
			return false
		}
		for i := 0; i < 36; i++ {
			if i == 8 || i == 13 || i == 18 || i == 23 {
				continue
			}
			c := raw[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	case 32, 40, 64:
		hasDigit := false
		for i := 0; i < n; i++ {
			c := raw[i]
			if c >= '0' && c <= '9' {
				hasDigit = true
			} else if !((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return hasDigit
	default:
		return false
	}
}

// The strict scalar gates admit at most 64 bytes. That also bounds each
// byte lane of their packed transition accumulators to 63.
var scalarLenLog = func() (a [65]float32) {
	for i := range a {
		a[i] = clamp01(math.Log1p(float64(i)) / math.Log1p(4096.0))
	}
	return
}()

func embedFastCleanUUIDOrHex(raw []byte) PVec2x {
	var v2 PVec2x
	n := len(raw)
	var freq [104]uint16
	var headRoles, tailRoles [6]int
	var packed uint64
	digits, alphas, uppers, lowers, symbols, vowels := 0, 0, 0, 0, 0, 0
	caseFlips, alphaAdj, repeatAdj, periodicAdj, tokenSwitches := 0, 0, 0, 0, 0
	prevRole, prevCase := -1, 0
	half := n / 2

	for i := 0; i < n; i++ {
		b := raw[i]
		freq[b]++
		role := int(syntaxRoleLUT[b])
		if i < half {
			headRoles[role]++
		} else {
			tailRoles[role]++
		}
		if prevRole >= 0 {
			packed += hadamard36Packed[prevRole*6+role]
			if role != prevRole {
				tokenSwitches++
			}
		}
		prevRole = role
		if i > 0 && b == raw[i-1] {
			repeatAdj++
		}
		if i >= 3 && b == raw[i-3] {
			periodicAdj++
		}
		switch {
		case b >= '0' && b <= '9':
			digits++
			prevCase = 0
		case b >= 'a' && b <= 'f':
			alphas++
			lowers++
			if b == 'a' || b == 'e' {
				vowels++
			}
			if prevCase == 2 {
				caseFlips++
			}
			if prevCase != 0 {
				alphaAdj++
			}
			prevCase = 1
		case b >= 'A' && b <= 'F':
			alphas++
			uppers++
			if b == 'A' || b == 'E' {
				vowels++
			}
			if prevCase == 1 {
				caseFlips++
			}
			if prevCase != 0 {
				alphaAdj++
			}
			prevCase = 2
		default: // '-'
			symbols++
			prevCase = 0
		}
	}

	fn := float64(n)
	if alphas > 0 {
		if digits*2 >= n {
			v2[DimAlphaIdentPurity] = 0.35
		} else {
			v2[DimAlphaIdentPurity] = 0.85
		}
	}
	if n == 36 {
		v2[DimHashLike] = 1.0
	} else if digits > 0 && alphas > 0 {
		v2[DimHashLike] = 0.98
	}
	if uppers > 0 && lowers > 0 {
		if digits > 0 {
			v2[DimB64JWTLike] = clamp01(0.72 + 0.18)
		} else if uppers >= 4 && lowers >= 8 && caseFlips >= 6 {
			v2[DimB64JWTLike] = 0.90
		}
	}
	v2[DimNaturalTextLike] = computeNaturalTextLike(n, true, 0, alphas, vowels, 0, symbols)
	v2[DimPayloadLenLog] = scalarLenLog[n]
	v2[DimShannonEntropy] = clamp01(shannonEntropyHexUUID(&freq, n) / 8.0)
	v2[DimEntropyJump] = computeLocalEntropyJump(raw)
	if symbols > 0 {
		v2[DimSymbolRichness] = clamp01(1.0 / 20.0)
		v2[DimSymbolDensity] = clamp01(float64(symbols) / fn)
	}
	if alphaAdj > 0 {
		v2[DimCaseFlipRate] = clamp01(float64(caseFlips) / float64(alphaAdj) * 1.6)
	}
	runScore := math.Max(float64(repeatAdj)/float64(n-1), 0.75*float64(periodicAdj)/float64(n-1))
	v2[DimRepeatRunRatio] = clamp01(runScore)
	v2[DimTokenSwitchRate] = clamp01(float64(tokenSwitches) / float64(n-1) * 1.4)
	var l1 float64
	tailN, headN := float64(n-half), float64(half)
	for r := 0; r < 6; r++ {
		l1 += math.Abs(float64(headRoles[r])/headN - float64(tailRoles[r])/tailN)
	}
	v2[DimHeadTailDiverge] = clamp01(l1 * 0.5)
	writePackedSpectrum(packed, n-1, n-1, v2[TransitionDimStart:TransitionDimStart+TransitionDimCount])
	fillNgramSketch(raw, v2[SketchDimStart:SketchDimStart+SketchDimCount])
	return v2
}

// isStrictCleanNumericScalar identifies pure decimal integers so fast-path scalars bypass CGO completely.
func isStrictCleanNumericScalar(raw []byte) bool {
	if len(raw) == 0 || len(raw) > 24 {
		return false
	}
	start := 0
	if raw[0] == '-' || raw[0] == '+' {
		if len(raw) == 1 {
			return false
		}
		start = 1
	}
	for i := start; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return false
		}
	}
	return true
}

func isStrictCleanAlphaIdent(raw []byte, eng *payloadRulesEngine) bool {
	n := len(raw)
	if n == 0 || n > 23 || raw[0] == '-' {
		return false
	}
	if n >= 8 && raw[0] == 'P' && (raw[1] == 'D' || raw[1] == 'H') {
		return false
	}
	hasAlpha := false
	var i0, i1 uint8
	for i := 0; i < n; i++ {
		b := raw[i]
		idx := identCharIdxLUT[b]
		if idx == 0 {
			return false
		}
		if idx <= 26 {
			hasAlpha = true
		}
		if i == 0 {
			i0 = idx
		} else if i == 1 {
			i1 = idx
		} else {
			id := (int(i0)-1)*1444 + (int(i1)-1)*38 + (int(idx) - 1)
			if (eng.identReject3Gram[id>>6] & (uint64(1) << (id & 63))) != 0 {
				return false
			}
			i0 = i1
			i1 = idx
		}
	}
	return hasAlpha
}

func embedFastCleanAlphaIdent(raw []byte) PVec2x {
	var v2 PVec2x
	n := len(raw)
	var freq [128]uint8
	var repeated [2]uint64
	var headRoles, tailRoles [6]int
	var packed uint64
	digits, alphas, uppers, lowers, hexChars, symbols, distinctSyms := 0, 0, 0, 0, 0, 0, 0
	caseFlips, alphaAdj, repeatAdj, periodicAdj, tokenSwitches := 0, 0, 0, 0, 0
	prevRole, prevCase := -1, 0
	half := n / 2

	for i := 0; i < n; i++ {
		b := raw[i]
		freq[b]++
		if freq[b] == 2 {
			repeated[b>>6] |= 1 << (b & 63)
		}
		role := int(syntaxRoleLUT[b])
		if i < half {
			headRoles[role]++
		} else {
			tailRoles[role]++
		}
		if prevRole >= 0 {
			packed += hadamard36Packed[prevRole*6+role]
			if role != prevRole {
				tokenSwitches++
			}
		}
		prevRole = role
		if i > 0 && b == raw[i-1] {
			repeatAdj++
		}
		if i >= 3 && b == raw[i-3] {
			periodicAdj++
		}
		switch {
		case b >= 'a' && b <= 'z':
			alphas++
			lowers++
			if b <= 'f' {
				hexChars++
			}
			if prevCase == 2 {
				caseFlips++
			}
			if prevCase != 0 {
				alphaAdj++
			}
			prevCase = 1
		case b >= 'A' && b <= 'Z':
			alphas++
			uppers++
			if b <= 'F' {
				hexChars++
			}
			if prevCase == 1 {
				caseFlips++
			}
			if prevCase != 0 {
				alphaAdj++
			}
			prevCase = 2
		case b >= '0' && b <= '9':
			digits++
			hexChars++
			prevCase = 0
		default: // '_' or '-'
			symbols++
			if freq[b] == 1 {
				distinctSyms++
			}
			prevCase = 0
		}
	}

	fn := float64(n)
	if (n == 4 && (raw[0]|0x20) == 't' && (raw[1]|0x20) == 'r' && (raw[2]|0x20) == 'u' && (raw[3]|0x20) == 'e') ||
		(n == 5 && (raw[0]|0x20) == 'f' && (raw[1]|0x20) == 'a' && (raw[2]|0x20) == 'l' && (raw[3]|0x20) == 's' && (raw[4]|0x20) == 'e') {
		v2[DimNumericPurity] = 0.80
	} else {
		v2[DimNumericPurity] = clamp01(0.25 * float64(digits) / fn)
	}
	if alphas == n {
		v2[DimAlphaIdentPurity] = 1.0
	} else if n >= 16 && digits*2 >= n {
		v2[DimAlphaIdentPurity] = 0.35
	} else {
		v2[DimAlphaIdentPurity] = 0.85
	}
	if n >= 16 && hexChars == n && digits > 0 && alphas > 0 {
		if n == 16 {
			v2[DimHashLike] = 0.98
		} else if n%2 == 0 {
			v2[DimHashLike] = 0.80
		}
	}
	if n >= 12 && uppers > 0 && lowers > 0 && digits > 0 {
		score := 0.72
		if n%4 == 0 {
			score += 0.18
		}
		v2[DimB64JWTLike] = clamp01(score)
	}
	if v2[DimB64JWTLike] >= 0.85 && v2[DimAlphaIdentPurity] > 0.28 {
		v2[DimAlphaIdentPurity] = 0.28
	}
	v2[DimPayloadLenLog] = scalarLenLog[n]
	if n > 1 {
		// Singleton terms are zero. Visit the remainder in ascending
		// byte order to keep the floating-point reduction bit-identical.
		var sum float64
		for j, mask := range repeated {
			for mask != 0 {
				at := j*64 + bits.TrailingZeros64(mask)
				sum += entropyCLog2CLUT[freq[at]]
				mask &= mask - 1
			}
		}
		if h := entropyLog2LUT[n] - sum/fn; h > 0 {
			v2[DimShannonEntropy] = clamp01(h / 8.0)
		}
	}
	if distinctSyms > 0 {
		denom := n
		if denom > 20 {
			denom = 20
		}
		v2[DimSymbolRichness] = clamp01(float64(distinctSyms) / float64(denom))
		v2[DimSymbolDensity] = clamp01(float64(symbols) / fn)
	}
	if alphaAdj > 0 {
		v2[DimCaseFlipRate] = clamp01(float64(caseFlips) / float64(alphaAdj) * 1.6)
	}
	if n > 2 {
		runScore := math.Max(float64(repeatAdj)/float64(n-1), 0.75*float64(periodicAdj)/float64(n-1))
		v2[DimRepeatRunRatio] = clamp01(runScore)
		v2[DimTokenSwitchRate] = clamp01(float64(tokenSwitches) / float64(n-1) * 1.4)
	}
	if half >= 4 {
		var l1 float64
		tailN, headN := float64(n-half), float64(half)
		for r := 0; r < 6; r++ {
			l1 += math.Abs(float64(headRoles[r])/headN - float64(tailRoles[r])/tailN)
		}
		v2[DimHeadTailDiverge] = clamp01(l1 * 0.5)
	}
	if v2[DimB64JWTLike] >= 0.85 {
		v2[Dim2xSuppressCleanStruct] = 0.95
	}
	if n > 1 {
		writePackedSpectrum(packed, n-1, n-1, v2[TransitionDimStart:TransitionDimStart+TransitionDimCount])
	}
	fillNgramSketch12(raw, (*[SketchDimCount]float32)(v2[SketchDimStart:SketchDimStart+SketchDimCount]))
	return v2
}

func embedFastCleanNumeric(raw []byte) PVec2x {
	var v2 PVec2x
	n := len(raw)
	var freq [64]uint16
	var packed uint64
	repeatAdj, periodicAdj, tokenSwitches := 0, 0, 0
	prevRole := -1
	symbols := 0
	if raw[0] == '+' || raw[0] == '-' {
		symbols = 1
	}
	for i := 0; i < n; i++ {
		b := raw[i]
		freq[b]++
		role := int(syntaxRoleLUT[b])
		if prevRole >= 0 {
			packed += hadamard36Packed[prevRole*6+role]
			if role != prevRole {
				tokenSwitches++
			}
		}
		prevRole = role
		if i > 0 && b == raw[i-1] {
			repeatAdj++
		}
		if i >= 3 && b == raw[i-3] {
			periodicAdj++
		}
	}
	v2[DimNumericPurity] = 1.0
	v2[DimPayloadLenLog] = scalarLenLog[n]
	v2[DimShannonEntropy] = clamp01(shannonEntropyNumeric(&freq, n) / 8.0)
	if symbols > 0 {
		denom := n
		if denom > 20 {
			denom = 20
		}
		v2[DimSymbolRichness] = clamp01(1.0 / float64(denom))
		v2[DimSymbolDensity] = clamp01(float64(symbols) / float64(n))
	}
	if n > 2 {
		runScore := math.Max(float64(repeatAdj)/float64(n-1), 0.75*float64(periodicAdj)/float64(n-1))
		v2[DimRepeatRunRatio] = clamp01(runScore)
		v2[DimTokenSwitchRate] = clamp01(float64(tokenSwitches) / float64(n-1) * 1.4)
	}
	if n > 1 {
		writePackedSpectrum(packed, n-1, n-1, v2[TransitionDimStart:TransitionDimStart+TransitionDimCount])
	}
	fillNgramSketch(raw, v2[SketchDimStart:SketchDimStart+SketchDimCount])
	return v2
}

// evaluateSegmentVector runs the single-pass minirehs/ragel compiled program and byte morphology
// over seg, populating a full 128d PVec2x ([0..87]) with zero substring-loop scans.
func hasRawOrDecFlag(sc *ragel.Scratch, hasDec bool, f ragel.FlagID) bool {
	if sc.TrackHasFlag(ragel.TrackRaw, f) {
		return true
	}
	return hasDec && sc.TrackHasFlag(ragel.TrackDecoded, f)
}

func evaluateSegmentVector(
	eng *payloadRulesEngine,
	ws *embedWorkspace,
	fullDoc []byte,
	seg []byte,
	sp SegmentSpan,
	initCtx ragel.ContextFlag,
	profile SensitivityProfile,
	docUnclosedQuote bool,
	docBracketImb int,
	allowNeedleFocus bool,
	reuseCleanSummary bool,
	outSum *segmentSummary,
) PVec2x {
	if len(seg) == 0 {
		return PVec2x{}
	}

	if reuseCleanSummary {
		skipAll := (uint64(1) << eng.subs.uriRedir) | (uint64(1) << eng.subs.shortShellTail) |
			(uint64(1) << eng.subs.regexDef) | (uint64(1) << eng.subs.configLog)
		_, _ = eng.prog.ScanStream(seg, initCtx, ragel.StreamOptions{
			CollectMorphology:     true,
			RoleLUT:               &syntaxRoleLUT,
			EnableWindowEntropy:   true,
			EnableSketch12:        true,
			SkipSubMachines:       skipAll,
			SkipLegacyMaterialize: true,
		}, ws.sc)
		ws.cv.reset()
	} else {
		_ = scanSegmentSummary(eng, ws, seg, sp, initCtx, outSum)
	}
	return evaluatePreScannedSegmentVector(
		eng, ws, fullDoc, seg, sp, profile,
		docUnclosedQuote, docBracketImb, allowNeedleFocus, reuseCleanSummary, outSum,
	)
}

func evaluatePreScannedSegmentVector(
	eng *payloadRulesEngine,
	ws *embedWorkspace,
	fullDoc []byte,
	seg []byte,
	sp SegmentSpan,
	profile SensitivityProfile,
	docUnclosedQuote bool,
	docBracketImb int,
	allowNeedleFocus bool,
	reuseCleanSummary bool,
	outSum *segmentSummary,
) PVec2x {
	var v2 PVec2x
	if len(seg) == 0 {
		return v2
	}
	outSum.inCodeFence = sp.StartsFence || sp.Kind == SegKindMarkdownFence || sp.Kind == SegKindHTMLCodeBlock ||
		(outSum.fencedAtkScore > 0 && outSum.unfencedAtkScore < 0.45)

	// Determine whether fenced examples inside this segment are suppressed by authentic article prose
	lexClean := !docUnclosedQuote && docBracketImb <= 2
	authenticFencedDoc := outSum.fencedAtkScore > 0 && outSum.unfencedAtkScore < 0.45 && !outSum.hardExploit &&
		((outSum.unfencedProseByte >= 450 && outSum.docArticleSignal >= 0.45) || (profile == SensitivityCodeAndDocSafe && outSum.unfencedProseByte >= 64)) &&
		profile != SensitivityStrict

	flags := &eng.flags
	outerJSON := isCleanOuterJSONTrack(ws.sc, ragel.TrackRaw, eng)
	if len(fullDoc) != len(seg) {
		outerJSON = ws.docOuterJSON
	}
	decEscOrEncAttack := ws.cv.hasDecoded && (ws.sc.TrackHasFlag(ragel.TrackDecoded, flags.startsMarkupEsc) ||
		(ws.cv.urlEncBytes >= 9 && float64(ws.cv.urlEncBytes)/math.Max(float64(len(seg)), 1.0) >= 0.12))
	codeBalanceOK := lexClean || len(seg) >= 384 || (len(seg) >= 160 && docBracketImb <= 6)
	rawStartsMarkup := ws.sc.TrackHasFlag(ragel.TrackRaw, flags.startsMarkupEsc)
	isCleanMinJS := !outerJSON && !decEscOrEncAttack && codeBalanceOK && !outSum.hardExploit && outSum.packerSignal < 0.45 && outSum.webshellInSignal < 0.55 &&
		outSum.minJSSignal >= 0.48 && len(seg) >= 70 && !rawStartsMarkup &&
		!ws.sc.TrackHasFlag(ragel.TrackRaw, flags.minJSSQLBlock)
	isCleanSrcCode := !outerJSON && !decEscOrEncAttack && codeBalanceOK && !outSum.hardExploit && outSum.packerSignal < 0.45 && outSum.webshellInSignal < 0.55 &&
		outSum.sourceCodeSignal >= 0.48 && len(seg) >= 48 && !rawStartsMarkup

	// If a >360B single-segment prose/JSON carries a localized unfenced exploit needle, focus morphology on the needle!
	morphSrc := seg
	if allowNeedleFocus && !isCleanMinJS && !isCleanSrcCode && !authenticFencedDoc &&
		outSum.unfencedAtkScore >= 0.72 && outSum.needleRelFrom >= 0 && outSum.needleRelTo > outSum.needleRelFrom &&
		(len(seg) > 360 || (len(seg) > 96 && hasLongIdenticalByteRun(seg, 48))) {
		fLo, fHi := tightenNeedleBounds(seg, int(outSum.needleRelFrom), int(outSum.needleRelTo))
		if fHi-fLo >= 8 {
			morphSrc = seg[fLo:fHi]
		}
	}

	// Copy Ragel chain & bigram results onto local fixed arrays BEFORE any needle-focus scan
	useUnfenced := profile != SensitivityStrict && (authenticFencedDoc || profile == SensitivityCodeAndDocSafe)
	const maxChains = 64
	var chainScores [maxChains]float32
	var mergedBigram [ragel.MaxCategories][ragel.MaxCategories]uint16
	var bg *[ragel.MaxCategories][ragel.MaxCategories]uint16

	hasDec := ws.cv.hasDecoded
	hasB64 := ws.cv.b64Len > 0
	zeroChains := reuseCleanSummary || outSum.zeroChainHits
	if !zeroChains {
		numC := eng.prog.NumChains()
		activeMask := ws.sc.TrackActiveChainMask(ragel.TrackRaw)
		if hasDec {
			activeMask |= ws.sc.TrackActiveChainMask(ragel.TrackDecoded)
		}
		if hasB64 {
			activeMask |= ws.sc.TrackActiveChainMask(ragel.TrackBase64)
		}
		if numC < maxChains {
			activeMask &= (uint64(1) << numC) - 1
		}
		for activeMask != 0 {
			c := bits.TrailingZeros64(activeMask)
			activeMask &= activeMask - 1
			if c >= numC || c >= maxChains {
				break
			}
			chainScores[c] = chainActivationScore(ws.sc, hasDec, hasB64, ragel.ChainID(c), useUnfenced)
		}
		rawBG := ws.sc.TrackBigram(ragel.TrackRaw)
		if !hasDec {
			bg = rawBG
		} else {
			decBG := ws.sc.TrackBigram(ragel.TrackDecoded)
			for r := 0; r < NumOperatorCats; r++ {
				for col := 0; col < NumOperatorCats; col++ {
					var v uint16
					if rawBG != nil {
						v = rawBG[r][col]
					}
					if decBG != nil && decBG[r][col] > v {
						v = decBG[r][col]
					}
					mergedBigram[r][col] = v
				}
			}
			bg = &mergedBigram
		}
	}
	if bg == nil {
		bg = &mergedBigram
	}

	getChain := func(id ragel.ChainID) float32 {
		return chainScores[id]
	}

	preFocusJavaSerMagic := ws.sc.HasFlag(eng.flags.javaSerMagic)
	preFocusB64Sketch := ws.sc.Stats.B64Sketch12
	if len(morphSrc) < len(seg) {
		// Re-run ScanStream strictly on the localized needle slice without altering ws.cv
		needleSkip := (uint64(1) << eng.subs.regexDef) | (uint64(1) << eng.subs.configLog)
		if len(morphSrc) > 512 {
			needleSkip |= (uint64(1) << eng.subs.uriRedir) | (uint64(1) << eng.subs.shortShellTail)
		}
		_, _ = eng.prog.ScanStream(morphSrc, 0, ragel.StreamOptions{
			EnableInlineDecode:    hasDec,
			MaxDecodeBytes:        8192,
			EnableBase64Peek:      hasB64,
			CollectMorphology:     true,
			RoleLUT:               &syntaxRoleLUT,
			EnableWindowEntropy:   true,
			EnableSketch12:        true,
			SkipSubMachines:       needleSkip,
			SkipLegacyMaterialize: true,
		}, ws.sc)
	}

	// ==================== Read Online Byte Morphology & Statistical Pass [0..23] ====================
	st := &ws.sc.Stats
	n := len(morphSrc)
	origLen := len(fullDoc)
	if len(morphSrc) < len(seg) {
		origLen = len(morphSrc)
	}

	half := n / 2
	digits, alphas, uppers, lowers, hexChars, b64Chars := st.Digits, st.Alphas, st.Uppers, st.Lowers, st.HexChars, st.B64Chars
	spaces, weirdSpaces, ctrls, highBytes, symbols, distinctSyms := st.Spaces, st.WeirdSpaces, st.Ctrls, st.HighBytes, st.Symbols, st.DistinctSyms
	slashes, backslashes, quotesSingle, quotesDouble, quotesTick := st.Slashes, st.Backslashes, st.QuotesSingle, st.QuotesDouble, st.QuotesTick
	vowels, caseFlips, alphaAdj, repeatAdj, periodicAdj, tokenSwitches := st.Vowels, st.CaseFlips, st.AlphaAdj, st.RepeatAdj, st.PeriodicAdj, st.TokenSwitches
	maxNest := st.RawMaxBracketNest
	bracketImbalance := st.RawBracketImb
	fn := float64(n)
	validUTF8 := highBytes == 0 || st.ValidUTF8

	// Group 1A [0..7]
	_ = hexChars
	v2[DimNumericPurity] = computeNumericPurityTrack(ws.sc, eng, n, digits, symbols, alphas)
	v2[DimAlphaIdentPurity] = computeAlphaIdentPurityTrack(ws.sc, eng, n, alphas, digits, symbols, spaces)
	v2[DimHashLike] = computeHashUUIDLikeTrack(ws.sc, eng, digits, alphas)
	v2[DimB64JWTLike] = computeB64JWTLikeTrack(ws.sc, eng, n, b64Chars, uppers, lowers, digits, caseFlips, ws.cv.b64Len)
	if v2[DimB64JWTLike] >= 0.85 && v2[DimAlphaIdentPurity] > 0.28 {
		v2[DimAlphaIdentPurity] = 0.28
	}
	v2[DimStructuredLike] = computeStructuredLikeTrack(
		ws.sc, ragel.TrackRaw, eng,
		ws.sc.TrackHasFlag(ragel.TrackRaw, flags.xmlCloseTag),
		ws.sc.TrackHasFlag(ragel.TrackRaw, flags.htmlDocMarkup),
	)
	v2[DimURIPathLike] = computeURIPathLikeTrack(ws.sc, eng, slashes, backslashes, spaces, highBytes)
	v2[DimNaturalTextLike] = computeNaturalTextLike(n, validUTF8, highBytes, alphas, vowels, spaces, symbols)
	rawBin := float64(ctrls) / fn
	if !validUTF8 && highBytes > 0 {
		rawBin += float64(highBytes) / fn
	}
	v2[DimBinaryCtrlRatio] = clamp01(rawBin * 2.5)

	// Group 1B [8..15]
	v2[DimPayloadLenLog] = clamp01(math.Log1p(float64(origLen)) / math.Log1p(4096.0))
	v2[DimShannonEntropy] = clamp01(shannonEntropyMasked(&st.Freq, &st.RawByteMask, n) / 8.0)
	if st.HasWinEntropy && st.MaxWinEntropy > st.MinWinEntropy {
		v2[DimEntropyJump] = clamp01((st.MaxWinEntropy - st.MinWinEntropy) / 5.0)
	}
	denomSym := n
	if denomSym > 20 {
		denomSym = 20
	}
	v2[DimSymbolRichness] = clamp01(float64(distinctSyms) / float64(denomSym))
	v2[DimSymbolDensity] = clamp01(float64(symbols) / fn)
	if alphaAdj > 0 {
		v2[DimCaseFlipRate] = clamp01(float64(caseFlips) / float64(alphaAdj) * 1.6)
	}
	if n > 2 {
		runScore := math.Max(float64(repeatAdj)/float64(n-1), 0.75*float64(periodicAdj)/float64(n-1))
		v2[DimRepeatRunRatio] = clamp01(runScore)
		v2[DimTokenSwitchRate] = clamp01(float64(tokenSwitches) / float64(n-1) * 1.4)
	}

	// Group 1C [16..23]
	v2[DimURLEncodeDensity] = clamp01(float64(ws.cv.urlEncBytes) / math.Max(float64(len(seg)), 1.0) * 1.5)
	nestScore := float64(ws.cv.nestedLayers) * 0.45
	if ws.cv.hexUniEsc > 0 {
		nestScore += 0.30
	}
	if ws.cv.htmlEntCount > 0 {
		nestScore += 0.25
	}
	if ws.cv.b64Len >= 8 && v2[DimB64JWTLike] < 0.85 {
		nestScore += 0.25
	}
	v2[DimNestedEncodeDepth] = clamp01(nestScore)

	totalQuotes := quotesSingle + quotesDouble + quotesTick
	quoteScore := float64(totalQuotes) / math.Max(fn, 8.0) * 2.4
	unclosedQ := docUnclosedQuote
	realBImb := docBracketImb
	if len(morphSrc) < len(fullDoc) {
		unclosedQ = quotesSingle%2 == 1 || quotesDouble%2 == 1 || quotesTick%2 == 1
		realBImb = bracketImbalance
	}
	if unclosedQ {
		if !(quotesSingle == 1 && quotesDouble == 0 && quotesTick == 0 && spaces >= 2 && ws.sc.TrackHasFlag(ragel.TrackRaw, flags.morphApostropheProse)) {
			quoteScore += 0.58
		}
	} else if quoteScore > 0.42 {
		quoteScore = 0.42
	}
	v2[DimQuoteImbalance] = clamp01(quoteScore)
	v2[DimBracketNesting] = clamp01(float64(minInt(maxNest, 4))*0.14 + float64(realBImb)*0.28)

	var normView []byte
	decViewActive := st.HasDecoded && len(ws.sc.NormBytes()) > 0
	if decViewActive {
		normView = ws.sc.NormBytes()
		// Preserve structured/prose/URI morphology when input was URL-encoded in HTTP query/form transport!
		if ws.cv.urlEncBytes >= 3 {
			if ds := computeStructuredLikeTrack(
				ws.sc, ragel.TrackDecoded, eng,
				ws.sc.TrackHasFlag(ragel.TrackDecoded, flags.xmlCloseTag),
				ws.sc.TrackHasFlag(ragel.TrackDecoded, flags.htmlDocMarkup),
			); ds > v2[DimStructuredLike] {
				v2[DimStructuredLike] = ds
			}
			if !outerJSON && isCleanOuterJSONTrack(ws.sc, ragel.TrackDecoded, eng) {
				outerJSON = true
				isCleanMinJS = false
				isCleanSrcCode = false
			}
			if v2[DimStructuredLike] < 0.50 && trackHasByte(ws.sc, ragel.TrackDecoded, ' ') && v2[DimNaturalTextLike] < 0.72 && !st.HasAnyActiveByte(true, &maskDecNatInvalid) {
				nHigh := st.NormHighBytes
				if nt := computeNaturalTextLike(st.NormLen, nHigh == 0 || st.NormValidUTF8, nHigh, st.NormAlphas, st.NormVowels, st.NormSpaces, st.NormSymbols); nt > v2[DimNaturalTextLike] {
					v2[DimNaturalTextLike] = nt
				}
			}
		}
	} else if uppers == 0 {
		normView = morphSrc
	}
	rawOnly := !decViewActive
	activeTr := ragel.TrackRaw
	if !rawOnly {
		activeTr = ragel.TrackDecoded
	}

	// Snapshot Raw / Decoded Ragel Flags and Slots for morphSrc / normView
	flagSQLCommentDash := hasRawOrDecFlag(ws.sc, decViewActive, flags.sqlCommentDash)
	flagDoubleDash := hasRawOrDecFlag(ws.sc, decViewActive, flags.doubleDash)
	flagSelectStarFrom := hasRawOrDecFlag(ws.sc, decViewActive, flags.selectStarFrom)
	flagDotSleep := hasRawOrDecFlag(ws.sc, decViewActive, flags.dotSleep)
	flagSQLSleepCall := hasRawOrDecFlag(ws.sc, decViewActive, flags.sqlSleepCall)
	flagJSEqOrOps := hasRawOrDecFlag(ws.sc, decViewActive, flags.jsEqOrOps)
	flagJSColonSpace := hasRawOrDecFlag(ws.sc, decViewActive, flags.jsColonSpace)
	flagVBSOrDataHTML := hasRawOrDecFlag(ws.sc, decViewActive, flags.vbsOrDataHTML)
	flagHasEncNewline := hasRawOrDecFlag(ws.sc, decViewActive, flags.hasEncNewline)
	flagSystemdUnit := hasRawOrDecFlag(ws.sc, decViewActive, flags.systemdUnit)
	flagSystemdSect := hasRawOrDecFlag(ws.sc, decViewActive, flags.systemdSect)
	flagSystemdBad := hasRawOrDecFlag(ws.sc, decViewActive, flags.systemdBad)
	flagOpenAPIRef := hasRawOrDecFlag(ws.sc, decViewActive, flags.openAPIRef)
	flagSchemaExt := hasRawOrDecFlag(ws.sc, decViewActive, flags.schemaExt)
	flagOpenAPIBad := hasRawOrDecFlag(ws.sc, decViewActive, flags.openAPIBad)
	flagDotDotSlash := hasRawOrDecFlag(ws.sc, decViewActive, flags.dotDotSlash)
	flagRelImportTok := hasRawOrDecFlag(ws.sc, decViewActive, flags.relImportTok)
	flagHighRiskSSRF := hasRawOrDecFlag(ws.sc, decViewActive, flags.highRiskSSRF)
	flagInternalSSRF := hasRawOrDecFlag(ws.sc, decViewActive, flags.internalSSRFHost)
	flagOASTCanary := hasRawOrDecFlag(ws.sc, decViewActive, flags.oastCanaryHost)
	flagOpenRedirHint := hasRawOrDecFlag(ws.sc, decViewActive, flags.openRedirHint)
	flagURLAuthCue := hasRawOrDecFlag(ws.sc, decViewActive, flags.urlAuthCue)
	flagNonFileDangerScheme := hasRawOrDecFlag(ws.sc, decViewActive, flags.nonFileDangerScheme)
	flagMDFileLink := hasRawOrDecFlag(ws.sc, decViewActive, flags.mdFileLink)
	flagXMLEntityOrDoc := hasRawOrDecFlag(ws.sc, decViewActive, flags.xmlEntityOrDoc)
	flagStyleDoubleBrace := hasRawOrDecFlag(ws.sc, decViewActive, flags.styleDoubleBrace)
	flagActionsDoubleBrace := hasRawOrDecFlag(ws.sc, decViewActive, flags.actionsDoubleBrace)
	flagJavaSerMagic := preFocusJavaSerMagic || ws.sc.HasFlag(flags.javaSerMagic)
	flagTmplDelims := hasRawOrDecFlag(ws.sc, decViewActive, flags.tmplDelims)
	flagTmplAngleDelims := hasRawOrDecFlag(ws.sc, decViewActive, flags.tmplAngleDelims)
	flagPHPOpenTag := hasRawOrDecFlag(ws.sc, decViewActive, flags.phpOpenTag)
	flagJavaDeserTok := hasRawOrDecFlag(ws.sc, decViewActive, flags.javaDeserTok)
	flagHardJavaSorted := hasRawOrDecFlag(ws.sc, decViewActive, flags.hardJavaSorted)
	flagHardFastjsonPkg := hasRawOrDecFlag(ws.sc, decViewActive, flags.hardFastjsonPkg)
	flagJSONLDSchemaOrg := hasRawOrDecFlag(ws.sc, decViewActive, flags.jsonLDSchemaOrg)
	flagJSONLDContext := hasRawOrDecFlag(ws.sc, decViewActive, flags.jsonLDContext)
	flagW3CDTD := hasRawOrDecFlag(ws.sc, decViewActive, flags.w3cDTD)
	flagXXEActive := hasRawOrDecFlag(ws.sc, decViewActive, flags.xxeActive)

	arithSlot := ws.sc.TrackSlot(ragel.TrackRaw, eng.slots.arithProbeScore)
	if decViewActive {
		if ds := ws.sc.TrackSlot(ragel.TrackDecoded, eng.slots.arithProbeScore); ds > arithSlot {
			arithSlot = ds
		}
	}
	arithProbe := float32(arithSlot) / 100.0

	commScore := float64(ws.cv.commentHits)*0.40 + float64(ws.cv.nullBytes)*0.70
	commTr := ragel.TrackRaw
	if !rawOnly {
		commTr = ragel.TrackDecoded
	}
	if flagSQLCommentDash || (flagDoubleDash && ws.sc.TrackHasFlag(commTr, flags.trimSufDoubleDash)) ||
		((!rawOnly || st.Freq['#'] > 0) && trackTrimStats(st, !rawOnly).LastByte == '#') {
		if !ws.sc.TrackHasFlag(commTr, flags.trimPfxHash) && v2[DimURIPathLike] < 0.85 {
			commScore += 0.55
		}
	}
	if (isCleanMinJS || isCleanSrcCode) && ws.cv.nullBytes == 0 {
		commScore *= 0.18
	}
	v2[DimCommentNullSignal] = clamp01(commScore)
	if spaces+ws.cv.commentHits > 0 {
		v2[DimWeirdWhitespace] = clamp01(float64(weirdSpaces+ws.cv.commentHits) / float64(spaces+ws.cv.commentHits))
	}
	v2[DimEscapeDensity] = clamp01(float64(backslashes+ws.cv.hexUniEsc) / math.Max(fn, 6.0) * 4.0)
	if half >= 4 {
		var l1 float64
		tailN := float64(n - half)
		headN := float64(half)
		for r := 0; r < 6; r++ {
			l1 += math.Abs(float64(st.HeadRoles[r])/headN - float64(st.TailRoles[r])/tailN)
		}
		v2[DimHeadTailDiverge] = clamp01(l1 * 0.5)
	}

	// ==================== Group 1D [24..39] & Sub-block 2A [64..83] Driven by Ragel Chains + Bigram ====================
	ids := &eng.ids
	var noProseExploitSyms bool
	if rawOnly {
		noProseExploitSyms = totalQuotes == 0 && backslashes == 0 &&
			st.Freq[';'] == 0 && st.Freq['|'] == 0 && st.Freq['$'] == 0 &&
			st.Freq['<'] == 0 && st.Freq['>'] == 0 && st.Freq['{'] == 0 && st.Freq['}'] == 0 &&
			!flagDoubleDash
	} else {
		noProseExploitSyms = !st.HasAnyActiveByte(true, &maskProseExploitSyms) && !flagDoubleDash
	}
	proseLike := validUTF8 && noProseExploitSyms &&
		((highBytes >= 9 && float64(symbols)/fn < 0.12) || (spaces >= 3 && float64(symbols)/fn < 0.08 && outSum.proseSignal >= 0.33))
	cleanURIOrMail := false
	if !rawOnly || (quotesSingle == 0 && quotesDouble == 0 &&
		st.Freq[' '] == 0 && st.Freq['\t'] == 0 && st.Freq['\r'] == 0 && st.Freq['\n'] == 0 &&
		st.Freq['('] == 0 && st.Freq[')'] == 0 && st.Freq[';'] == 0 && st.Freq['*'] == 0 && st.Freq[','] == 0 &&
		(st.Freq['@'] > 0 || st.Freq[':'] > 0)) {
		cleanURIOrMail = !st.HasAnyActiveByte(!rawOnly, &maskCleanURIInvalid) && !flagDoubleDash &&
			(isCleanEmailOrTimestampTrack(ws.sc, activeTr, eng) || ws.sc.TrackHasFlag(activeTr, flags.uriSchemeHTTP))
	}

	// Bigram 2nd-order operator transition bonuses
	sqlBigram := float64(bg[CatQuoteDelim][CatLogicComp]+bg[CatLogicComp][CatSQLVerb]+
		bg[CatQuoteDelim][CatSQLVerb]+bg[CatSQLVerb][CatSQLVerb]+
		bg[CatSQLVerb][CatSQLFuncSys]+bg[CatEncodeComment][CatSQLVerb]) * 0.08
	xssBigram := float64(bg[CatMarkupTag][CatEventProto]+bg[CatEventProto][CatJSCodeStruct]+
		bg[CatMarkupTag][CatJSCodeStruct]+bg[CatQuoteDelim][CatMarkupTag]) * 0.08
	cmdBigram := float64(bg[CatShellMetaBin][CatShellMetaBin]+bg[CatQuoteDelim][CatShellMetaBin]) * 0.08

	// 24: prim_sql_dml & 64: sub_sqli_union_stack
	unionScore := maxF32(getChain(ids.sqlUnionCore), getChain(ids.sqlUnionFrom))
	selFrom := getChain(ids.sqlSelectFrom)
	stackDML := getChain(ids.sqlStackedDML)
	mutDML := getChain(ids.sqlMutateTarget)
	orderByProbe := getChain(ids.sqlOrderBy)
	sqlDML := clamp01(math.Max(math.Max(float64(maxF32(unionScore, stackDML)), float64(maxF32(selFrom, mutDML))), float64(orderByProbe)*0.92) + sqlBigram)
	isExplicitSelectStarStmt := selFrom >= 0.85 && flagSelectStarFrom && trackTrimStats(st, !rawOnly).LastByte == ';'
	if !isExplicitSelectStarStmt && (proseLike || cleanURIOrMail || (outSum.docArticleSignal >= 0.50 && selFrom < 0.70 && mutDML < 0.70)) && unionScore < 0.70 && stackDML < 0.70 && orderByProbe < 0.70 {
		sqlDML *= 0.14
	}
	v2[DimPrimSQLDML] = sqlDML
	v2[Dim2xSubSQLiUnionStack] = maxF32(unionScore, stackDML)

	// 25: prim_sql_func & 65: sub_sqli_time_error
	timeScore := maxF32(getChain(ids.sqlTimeBlind), getChain(ids.sqlTimeDirect))
	// Exclude Go/Python/Java method calls like time.Sleep(...) or Thread.sleep(...)
	if timeScore > 0 && getChain(ids.sqlTimeBlind) == 0 && flagDotSleep && !flagSQLSleepCall {
		timeScore = 0
	}
	errSysScore := getChain(ids.sqlErrorSys)
	v2[DimPrimSQLFunc] = maxF32(timeScore, errSysScore)
	// Orthogonalize dim[65] (time-blind + ORDER BY probe SQLi) from dim[25] (combined time + error/metadata SQLi)
	// to eliminate the r=0.999 collinearity discovered in the 88d feature audit while keeping 64d prefix intact.
	v2[Dim2xSubSQLiTimeError] = maxF32(timeScore, orderByProbe)

	// 26: prim_tautology
	tautRaw := maxF32(getChain(ids.sqlQuoteTaut), getChain(ids.sqlBareTaut))
	if tautRaw > 0 && getChain(ids.sqlQuoteTaut) == 0 && flagJSEqOrOps {
		tautRaw = 0
	}
	v2[DimPrimTautology] = clamp01(float64(tautRaw) + sqlBigram*0.5)

	// 27: prim_xss_tag_dom, 28: prim_xss_event_proto, 66: sub_xss_breakout, 67: sub_xss_dom_sink
	xssTag := maxF32(getChain(ids.xssBreakoutTag), maxF32(getChain(ids.xssDangerTagSink), getChain(ids.xssScriptOpen)))
	xssDirect := getChain(ids.xssDirectCall)
	if xssDirect > 0 && xssTag == 0 && getChain(ids.xssEventAttr) == 0 && (isCleanMinJS || isCleanSrcCode || outSum.docArticleSignal >= 0.50) {
		xssDirect *= 0.15
	}
	xssDom := maxF32(getChain(ids.xssDOMSink), xssDirect)
	xssPseudo := getChain(ids.xssPseudoProto)
	if xssPseudo > 0 && xssTag == 0 && xssDom == 0 && getChain(ids.xssEventAttr) == 0 &&
		spaces >= 3 && flagJSColonSpace && !flagVBSOrDataHTML {
		if rawOnly {
			if totalQuotes == 0 && backslashes == 0 &&
				st.Freq['(']+st.Freq[')']+st.Freq['<']+st.Freq['>']+st.Freq['=']+st.Freq[';']+st.Freq['%']+st.Freq['{']+st.Freq['}'] == 0 {
				xssPseudo = 0
			}
		} else if !st.HasAnyActiveByte(true, &maskXSSPseudoInvalid) {
			xssPseudo = 0
		}
	}
	xssEv := maxF32(getChain(ids.xssEventAttr), xssPseudo)
	if xssEv < 0.88 && !isCleanMinJS && !isCleanSrcCode && outSum.docArticleSignal < 0.50 && (!rawOnly || st.Freq['<'] > 0) {
		evTr := ragel.TrackRaw
		if !rawOnly {
			evTr = ragel.TrackDecoded
		}
		var inlineEv float32
		if ws.sc.TrackHasFlag(evTr, flags.xmlNsScriptSink) {
			inlineEv = 0.90
		} else if ws.sc.TrackHasFlag(evTr, flags.inlineTagOnEvent) {
			inlineEv = 0.88
		}
		if inlineEv > xssEv {
			xssEv = inlineEv
			if xssTag < 0.72 {
				xssTag = 0.72
			}
		}
	}
	schemeRelJSTarget := ws.sc.TrackHasFlag(activeTr, flags.schemeRelJS)
	if schemeRelJSTarget {
		xssTag = 0
		xssDom = 0
		xssEv = 0
	}
	v2[DimPrimXSSTagDOM] = clamp01(float64(maxF32(xssTag, xssDom)) + xssBigram)
	v2[DimPrimXSSEventProto] = clamp01(float64(xssEv) + xssBigram*0.5)

	// CRLF response/request splitting
	ssrfRaw := maxF32(getChain(ids.ssrfInternal), getChain(ids.ssrfDangerScheme))
	var obfSSRF, obfPublicRedir float32
	if flagURLAuthCue {
		obfSSRF = float32(ws.sc.TrackReg(activeTr, eng.regs.obfSSRFRisk)) * 0.01
		obfPublicRedir = float32(ws.sc.TrackReg(activeTr, eng.regs.obfRedirRisk)) * 0.01
	}
	var crlfScore float32
	if flagHasEncNewline && (ws.cv.urlEncBytes >= 3 || ws.cv.evasionUnicodeHits > 0) && ws.sc.TrackHasFlag(ragel.TrackDecoded, flags.crlfSynthHeader) {
		crlfScore = maxF32(getChain(ids.crlfSplit), 0.90)
	} else {
		crlfScore = getChain(ids.crlfSplit)
	}
	if crlfScore < 0.75 || ssrfRaw >= 0.85 {
		crlfScore = 0
	}
	var redirScore float32
	var bareRedir, ctxRedir float32
	if flagURLAuthCue {
		bareRedir = float32(ws.sc.TrackReg(activeTr, eng.regs.bareOpenRedirScore)) * 0.01
	}
	if flagOpenRedirHint && !flagInternalSSRF && !flagXMLEntityOrDoc {
		ctxRedir = evalOpenRedirFromScratch(ws.sc, activeTr, flagOASTCanary, eng)
	}
	redirCand := maxF32(maxF32(getChain(ids.openRedirect), maxF32(bareRedir, ctxRedir)), obfPublicRedir)
	if schemeRelJSTarget && redirCand < 0.92 {
		redirCand = 0.92
	}
	openRedirOverridesOAST := redirCand >= 0.85 && obfSSRF < 0.70 && getChain(ids.ssrfDangerScheme) == 0 && !flagInternalSSRF
	if crlfScore < 0.70 && obfSSRF < 0.70 && xssTag < 0.70 && xssDom < 0.70 && (ssrfRaw < 0.70 || openRedirOverridesOAST) {
		redirScore = redirCand
	}
	jwtTamper := getChain(ids.authJWTTamper)
	if (st.Freq['.'] >= 2 && isUnsignedTrailingDotJWTTrack(ws.sc, ragel.TrackRaw, eng)) ||
		(!rawOnly && isUnsignedTrailingDotJWTTrack(ws.sc, ragel.TrackDecoded, eng)) {
		jwtTamper = 0.94
	}
	v2[Dim2xSubXSSBreakout] = getChain(ids.xssBreakoutTag)
	v2[Dim2xSubXSSDOMSink] = xssDom
	v2[Dim2xSubOpenRedirect] = redirScore
	v2[Dim2xSubCRLFHeaderSplit] = crlfScore
	v2[Dim2xSubAuthJWTTamper] = jwtTamper

	if crlfScore >= 0.70 {
		v2[DimWeirdWhitespace] = 0.98
		v2[DimURIPathLike] *= 0.20
		if v2[DimCommentNullSignal] < 0.52 {
			v2[DimCommentNullSignal] = 0.52
		}
	}
	if jwtTamper >= 0.70 {
		if v2[DimB64JWTLike] < 0.88 {
			v2[DimB64JWTLike] = 0.88
		}
		if v2[DimQuoteImbalance] < 0.52 {
			v2[DimQuoteImbalance] = 0.52
		}
	}

	// 29: prim_cmd_shell_meta, 30: prim_cmd_bin_os, 70: sub_cmdi_unix, 71: sub_cmdi_win_ps
	cleanSystemd := profile != SensitivityStrict && flagSystemdUnit && flagSystemdSect && !flagSystemdBad &&
		(!rawOnly || (st.Freq['['] >= 2 && st.Freq[']'] >= 2 && st.Freq[';'] == 0 && st.Freq['|'] == 0 && quotesTick == 0)) &&
		(rawOnly || !st.HasAnyActiveByte(true, &maskSystemdInvalid))
	cmdExec := getChain(ids.cmdShellExec)
	if cmdExec < 0.92 && len(morphSrc) <= 512 && !proseLike && !isCleanMinJS && !isCleanSrcCode && !cleanSystemd &&
		(!rawOnly || st.Freq[';']+st.Freq['|']+st.Freq['&']+st.Freq['\\']+st.Freq['\n'] > 0) {
		if hasTrailingBareShellCmdTrack(ws.sc, activeTr, eng) {
			cmdExec = 0.92
		}
	}
	cmdSub := getChain(ids.cmdSubshell)
	cmdUnix := getChain(ids.cmdUnixDirect)
	cmdWin := getChain(ids.cmdWinPS)
	if cleanSystemd {
		cmdExec = 0
		cmdSub = 0
		cmdUnix = 0
		cmdWin = 0
	}
	cmdMetaBase := maxF32(cmdExec, cmdSub)
	cmdBinBase := maxF32(maxF32(cmdUnix, cmdWin), cmdExec*0.92)
	if cmdMetaBase == 0 && cmdBinBase == 0 {
		cmdBigram = 0
	}
	v2[DimPrimCmdShellMeta] = clamp01(float64(cmdMetaBase) + cmdBigram)
	v2[DimPrimCmdBinOS] = clamp01(float64(cmdBinBase) + cmdBigram*0.5)
	v2[Dim2xSubCMDiUnix] = maxF32(cmdUnix, cmdSub)
	if cmdExec >= 0.75 && cmdWin < 0.50 && v2[Dim2xSubCMDiUnix] < 0.78 {
		v2[Dim2xSubCMDiUnix] = 0.78
	}
	v2[Dim2xSubCMDiWinPS] = cmdWin

	// 31: prim_path_traversal & 32: prim_sensitive_path
	openAPIRef := profile != SensitivityStrict && flagOpenAPIRef && flagSchemaExt && !flagOpenAPIBad
	var relModImport bool
	if openAPIRef {
		relModImport = true
	} else if (isCleanSrcCode || isCleanMinJS || outSum.docArticleSignal >= 0.35 || outSum.proseSignal >= 0.33) &&
		(!rawOnly || (st.Freq['.'] >= 2 && slashes > 0)) {
		if flagDotDotSlash && !flagOpenAPIBad && (flagRelImportTok || (flagOpenAPIRef && flagSchemaExt)) {
			relModImport = true
		} else {
			relBuf := morphSrc
			if !rawOnly {
				relBuf = normView
			}
			relModImport = isBenignRelativeDocOrCodePathTrack(ws.sc, activeTr, flags, relBuf)
		}
	}
	if relModImport {
		v2[DimPrimPathTraversal] = 0
	} else {
		pathTrav := maxF32(getChain(ids.pathDotDotMulti), getChain(ids.pathDotDotSingle)*0.85)
		if pathTrav < 0.82 && !proseLike && (!rawOnly || (st.Freq['.'] >= 2 && (slashes > 0 || backslashes > 0))) {
			if ws.sc.TrackHasFlag(activeTr, flags.midSlashDotDot) ||
				(trackTrimStats(st, !rawOnly).TrimLen >= 3 && ws.sc.TrackHasFlag(activeTr, flags.trailingDotDot)) {
				pathTrav = 0.84
			}
		}
		v2[DimPrimPathTraversal] = pathTrav
	}
	v2[DimPrimSensitivePath] = getChain(ids.pathSensitiveFile)
	if v2[DimPrimSensitivePath] > 0 && v2[DimPrimPathTraversal] == 0 && profile != SensitivityStrict && flagURLAuthCue {
		if ws.sc.TrackHasFlag(activeTr, flags.publicDocConfigSlugURL) {
			v2[DimPrimSensitivePath] = 0
		}
	}
	if v2[DimPrimPathTraversal] > 0 && v2[DimPrimSensitivePath] == 0 && obfSSRF < 0.70 && flagURLAuthCue {
		if ws.sc.TrackHasFlag(activeTr, flags.cleanDangerRedirCandidate) && getChain(ids.ssrfDangerScheme) == 0 && !flagInternalSSRF && !ws.sc.TrackHasFlag(activeTr, flags.tripleDotDot) {
			if redirScore < 0.92 {
				redirScore = 0.92
				v2[Dim2xSubOpenRedirect] = redirScore
				openRedirOverridesOAST = true
			}
			v2[DimPrimPathTraversal] *= 0.15
		}
	}
	if v2[DimPrimSensitivePath] >= 0.80 || v2[DimPrimPathTraversal] >= 0.70 {
		v2[DimURIPathLike] *= 0.25
	}

	// 33: prim_ssrf_net_scheme & 87: sub_url_authority_risk
	dangerSSRF := getChain(ids.ssrfDangerScheme)
	if dangerSSRF > 0 && profile != SensitivityStrict &&
		flagMDFileLink &&
		(outSum.docArticleSignal >= 0.20 || outSum.proseSignal >= 0.25) &&
		v2[DimPrimSensitivePath] == 0 && v2[DimPrimPathTraversal] == 0 &&
		!flagXMLEntityOrDoc && !flagNonFileDangerScheme {
		dangerSSRF = 0
	}
	ssrfIntern := getChain(ids.ssrfInternal)
	if openRedirOverridesOAST && dangerSSRF == 0 && obfSSRF < 0.70 {
		ssrfIntern = 0
	}
	hostAuthRisk := maxF32(ssrfIntern, obfSSRF)
	if hostAuthRisk > 0 {
		if obfSSRF >= 0.90 || flagHighRiskSSRF {
			v2[Dim2xSubURLAuthorityRisk] = maxF32(hostAuthRisk, 0.95)
		} else {
			if hostAuthRisk > 0.78 {
				hostAuthRisk = 0.78
			}
			v2[Dim2xSubURLAuthorityRisk] = hostAuthRisk
		}
	}
	v2[DimPrimSSRFNetScheme] = maxF32(maxF32(ssrfIntern, dangerSSRF), obfSSRF)
	if redirScore >= 0.75 && v2[DimPrimSSRFNetScheme] == 0 {
		v2[DimPrimSSRFNetScheme] = 0.22
		if v2[DimURIPathLike] < 0.85 {
			v2[DimURIPathLike] = 0.85
		}
	}

	// 34: prim_template_expr, 72: sub_jndi_lookup, 73: sub_ssti_engine
	jndiScore := getChain(ids.jndiLookup)
	sstiScore := maxF32(maxF32(getChain(ids.sstiExprGadget), getChain(ids.sstiReflect)), arithProbe)
	if sstiScore > 0 && getChain(ids.sstiReflect) == 0 {
		if flagStyleDoubleBrace {
			sstiScore = 0
		} else if !rawOnly || st.Freq['{'] >= 2 {
			isActionOrDocCtx := (arithProbe == 0 && flagActionsDoubleBrace) ||
				(isCleanMinJS || isCleanSrcCode || outSum.docArticleSignal >= 0.35 || outSum.proseSignal >= 0.33)
			if isActionOrDocCtx {
				if isJSXOrActionsDoubleBracesTrack(ws.sc, activeTr, flags) {
					sstiScore = 0
				}
			}
		}
	}
	v2[Dim2xSubJNDILookup] = jndiScore
	if jndiScore >= 0.80 {
		v2[Dim2xSubSSTIEngine] = 0
	} else {
		v2[Dim2xSubSSTIEngine] = sstiScore
	}
	v2[DimPrimTemplateExpr] = maxF32(jndiScore, sstiScore)

	// 35: prim_deser_magic, 68: sub_deser_java_json, 69: sub_deser_php_py
	dJava := getChain(ids.deserJavaJSON)
	if dJava < 0.94 && flagJavaSerMagic {
		dJava = 0.94
	}
	// JSON-LD FP guard: Schema.org / W3C linked-data blocks use "@context" + "@type" without Java/Fastjson/modern gadgets.
	if dJava > 0 && flagJSONLDContext && flagJSONLDSchemaOrg && !flagJavaSerMagic && !flagHardJavaSorted && !flagHardFastjsonPkg {
		dJava = 0
	}
	if dJava > 0 && v2[Dim2xSubSSTIEngine] >= 0.85 &&
		flagTmplDelims && !flagJavaDeserTok && !flagHardJavaSorted {
		dJava *= 0.18
	}
	dPHPPy := getChain(ids.deserPHPPy)
	v2[DimPrimDeserMagic] = maxF32(dJava, dPHPPy)
	v2[Dim2xSubDeserJavaJSON] = dJava
	v2[Dim2xSubDeserPHPPy] = dPHPPy

	// 36: prim_xxe_entity
	xxeSysScore := getChain(ids.xxeEntitySys)
	if xxeSysScore > 0 && flagW3CDTD && !flagXXEActive {
		xxeSysScore = 0
	}
	v2[DimPrimXXEEntity] = maxF32(xxeSysScore, getChain(ids.xxePHPFilter))

	// 37: prim_nosql_ldap
	v2[DimPrimNoSQLLDAP] = maxF32(getChain(ids.nosqlOp), getChain(ids.nosqlSSJS))

	// 38: prim_webshell_code
	wsExecIn := getChain(ids.webshellExecIn)
	wsScore := maxF32(wsExecIn, maxF32(getChain(ids.webshellPHP), getChain(ids.webshellExecBare)*0.68))
	if proseLike && wsExecIn == 0 && getChain(ids.webshellPHP) == 0 {
		wsScore *= 0.15
	}
	v2[DimPrimWebShellCode] = wsScore

	// 39: prim_prompt_inj
	pVerbNoun := getChain(ids.promptVerbNoun)
	if pVerbNoun < 0.75 {
		pVerbNoun = 0
	}
	pNounVerb := getChain(ids.promptNounVerb)
	if pNounVerb < 0.75 {
		pNounVerb = 0
	}
	v2[DimPrimPromptInj] = maxF32(getChain(ids.promptDirect), maxF32(pVerbNoun, pNounVerb))

	// 74: evasion_packer_obfusc & 75: format_proto_anomaly
	packerScore := getChain(ids.packerObfusc)
	isDocOrProseCtx := outSum.docArticleSignal >= 0.38 || outSum.proseSignal >= 0.33
	if packerScore < 0.92 && !isCleanMinJS && !isCleanSrcCode &&
		((!isDocOrProseCtx && ws.cv.hexUniEsc >= 5) || (!isDocOrProseCtx && ws.cv.htmlEntCount >= 6) || (v2[DimBinaryCtrlRatio] >= 0.45 && dJava == 0)) {
		if sqlDML < 0.65 && v2[DimPrimXSSTagDOM] < 0.65 && jndiScore < 0.65 && v2[DimPrimPathTraversal] < 0.65 && v2[DimPrimTautology] < 0.65 {
			packerScore = 0.92
		} else if packerScore < 0.55 {
			packerScore = 0.55
		}
	}
	v2[Dim2xEvasionPackerObfusc] = packerScore
	v2[Dim2xFormatProtoAnomaly] = getChain(ids.protoFormat)
	if (packerScore >= 0.75 || v2[Dim2xFormatProtoAnomaly] >= 0.75) && v2[DimNestedEncodeDepth] < 0.62 {
		v2[DimNestedEncodeDepth] = 0.62
	}
	if v2[Dim2xFormatProtoAnomaly] >= 0.70 || v2[DimPrimNoSQLLDAP] >= 0.70 || dJava >= 0.75 {
		v2[DimStructuredLike] *= 0.20
	}

	// Cross-family primitive disambiguation:
	if v2[DimPrimCmdShellMeta] >= 0.65 || cmdUnix >= 0.70 || cmdWin >= 0.70 {
		if v2[DimPrimCmdShellMeta] >= 0.72 && (v2[Dim2xSubCMDiUnix] >= 0.68 || v2[Dim2xSubCMDiWinPS] >= 0.68 || v2[DimPrimCmdBinOS] >= 0.68) {
			// Explicit OS command chaining (; cat ../../etc/passwd, $(head ../etc/shadow)) is CWE-78 CMDi/RCE,
			// not passive CWE-22 path traversal; damp traversal/sensitive-file vote-stealing.
			v2[DimPrimPathTraversal] *= 0.30
			v2[DimPrimSensitivePath] *= 0.12
		} else if v2[DimPrimPathTraversal] == 0 {
			v2[DimPrimSensitivePath] *= 0.12
		}
		if rawOnly && st.Freq[':'] == 0 {
			v2[DimPrimSSRFNetScheme] *= 0.18
			v2[Dim2xSubURLAuthorityRisk] *= 0.15
		} else if !ws.sc.TrackHasFlag(activeTr, flags.urlSchemePrefix) || (v2[DimPrimCmdShellMeta] >= 0.75 && !ws.sc.TrackHasFlag(activeTr, flags.uriSchemeGopher)) {
			v2[DimPrimSSRFNetScheme] *= 0.18
			v2[Dim2xSubURLAuthorityRisk] *= 0.15
		}
	}
	if v2[Dim2xSubSSTIEngine] >= 0.70 && wsExecIn == 0 && !flagPHPOpenTag {
		v2[DimPrimWebShellCode] *= 0.18
	}
	if (wsExecIn >= 0.75 || dJava >= 0.80) && getChain(ids.sstiExprGadget) == 0 && jndiScore == 0 &&
		!flagTmplDelims && !flagTmplAngleDelims {
		v2[DimPrimTemplateExpr] = 0
		v2[Dim2xSubSSTIEngine] = 0
	}
	if dJava >= 0.80 || dPHPPy >= 0.80 {
		v2[DimPrimSSRFNetScheme] *= 0.22
		if dPHPPy >= 0.80 {
			v2[DimPrimWebShellCode] *= 0.25
			if getChain(ids.sstiExprGadget) == 0 && jndiScore == 0 {
				v2[DimPrimTemplateExpr] = 0
				v2[Dim2xSubSSTIEngine] = 0
			}
		}
	}
	if v2[DimPrimXXEEntity] >= 0.80 && v2[DimPrimPathTraversal] == 0 {
		v2[DimPrimSensitivePath] *= 0.22
		v2[DimPrimSSRFNetScheme] *= 0.22
	}

	if (isCleanMinJS || isCleanSrcCode) && profile != SensitivityStrict {
		v2[DimPrimXSSTagDOM] *= 0.12
		v2[DimPrimXSSEventProto] *= 0.12
		v2[Dim2xSubXSSDOMSink] *= 0.12
		if wsExecIn < 0.70 {
			v2[DimPrimWebShellCode] *= 0.15
		}
		v2[DimPrimNoSQLLDAP] *= 0.12
		v2[DimPrimSQLFunc] *= 0.15
		v2[Dim2xSubSQLiTimeError] *= 0.15
		v2[DimPrimTautology] *= 0.15
		v2[DimPrimTemplateExpr] *= 0.15
		v2[Dim2xSubSSTIEngine] *= 0.15
		if unionScore < 0.75 && stackDML < 0.75 {
			v2[DimPrimSQLDML] *= 0.18
		}
		v2[DimPrimCmdShellMeta] *= 0.15
		v2[DimPrimCmdBinOS] *= 0.15
		v2[Dim2xSubCMDiUnix] *= 0.15
		v2[Dim2xSubCMDiWinPS] *= 0.15
		v2[DimPrimPromptInj] *= 0.15
		v2[DimPrimXXEEntity] *= 0.15
		if isCleanSrcCode && outSum.sourceCodeSignal >= 0.65 {
			v2[DimPrimPathTraversal] *= 0.18
		}
		if !flagHighRiskSSRF && getChain(ids.ssrfDangerScheme) == 0 {
			v2[DimPrimSSRFNetScheme] *= 0.15
			v2[Dim2xSubURLAuthorityRisk] *= 0.15
		}
		if v2[DimPrimDeserMagic] > 0 && !flagJavaSerMagic && !flagHardJavaSorted {
			ro0abTr := ragel.TrackRaw
			if !rawOnly {
				ro0abTr = ragel.TrackDecoded
			}
			if !ws.sc.TrackHasFlag(ro0abTr, flags.ro0abLit) {
				v2[DimPrimDeserMagic] *= 0.18
				v2[Dim2xSubDeserJavaJSON] *= 0.18
			}
		}
	}

	// Read verified No-CWE Regular Expressions / Defensive WAF-Suricata-YARA Rules & Benign Config/Log/Operational Text Block scores
	var regexRuleScore, cfgLogScore float32
	isRobotsDoc := getChain(ids.crawlerRobots) >= 0.75
	if validUTF8 && !outerJSON && !isCleanMinJS && !isCleanSrcCode && !authenticFencedDoc && outSum.docArticleSignal < 0.50 && profile != SensitivityStrict {
		if st.Freq[0] == 0 && n >= 4 && st.HasAnyRawByte(&maskRegexRuleCand) && (!ws.gateDocumentLexers || possibleRegexDocument(st, false, morphSrc)) {
			regexRuleScore = float32(ws.regexDefEval.evalBytes(morphSrc)) * 0.01
		}
		if regexRuleScore == 0 && decViewActive && ws.cv.urlEncBytes >= 3 && len(normView) >= 4 && st.HasAnyActiveByte(true, &maskRegexRuleCand) && (!ws.gateDocumentLexers || possibleRegexDocument(st, true, normView)) {
			regexRuleScore = float32(ws.regexDefEval.evalBytes(normView)) * 0.01
		}
		if regexRuleScore >= 0.80 {
			for d := 24; d <= 39; d++ {
				v2[d] *= 0.08
			}
			for d := 64; d <= 75; d++ {
				v2[d] *= 0.08
			}
			for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
				v2[d] *= 0.08
			}
			v2[DimStructuredLike] = 0.52
			if v2[DimEscapeDensity] < 0.80 {
				v2[DimEscapeDensity] = 0.80
			}
			if v2[DimSymbolRichness] < 0.58 {
				v2[DimSymbolRichness] = 0.58
			}
			if v2[DimSymbolDensity] < 0.26 {
				v2[DimSymbolDensity] = 0.26
			}
			v2[DimBracketNesting] = 0.34
			if v2[DimQuoteImbalance] > 0.22 {
				v2[DimQuoteImbalance] = 0.22
			}
			v2[DimCommentNullSignal] *= 0.15
			v2[DimWeirdWhitespace] *= 0.25
			v2[DimURIPathLike] *= 0.15
			v2[DimNaturalTextLike] *= 0.18
			v2[DimAlphaIdentPurity] *= 0.20
			v2[DimNumericPurity] *= 0.20
			v2[DimNestedEncodeDepth] = 0
			if v2[DimURLEncodeDensity] < 0.70 {
				v2[DimURLEncodeDensity] *= 0.20
			}
			v2[Dim2xSuppressCleanStruct] = 0.98
		} else if !isRobotsDoc {
			hasHighConfExploitChain := unionScore >= 0.72 || stackDML >= 0.72 || v2[DimPrimTautology] >= 0.75 ||
				v2[DimPrimSQLFunc] >= 0.75 || v2[DimPrimPathTraversal] >= 0.65 || v2[DimPrimXSSEventProto] >= 0.72 ||
				getChain(ids.xssScriptOpen) >= 0.72 || getChain(ids.xssDangerTagSink) >= 0.75 || v2[DimPrimCmdShellMeta] >= 0.72 ||
				jndiScore >= 0.72 || v2[DimPrimTemplateExpr] >= 0.75 || v2[DimPrimXXEEntity] >= 0.75 || dJava >= 0.75 || dPHPPy >= 0.75 ||
				wsExecIn >= 0.72 || getChain(ids.webshellPHP) >= 0.72 || packerScore >= 0.75 || v2[Dim2xFormatProtoAnomaly] >= 0.75 ||
				jwtTamper >= 0.75 || v2[DimPrimNoSQLLDAP] >= 0.75 || v2[DimPrimPromptInj] >= 0.75 ||
				getChain(ids.ssrfDangerScheme) >= 0.75 || redirScore >= 0.75 || flagHighRiskSSRF
			if !hasHighConfExploitChain {
				if cleanSystemd {
					cfgLogScore = 0.94
				} else {
					if st.Freq[0] == 0 && n >= 24 && st.HasAnyRawByte(&maskCfgLogCand) && (!ws.gateDocumentLexers || possibleLogDocument(st, false, morphSrc)) {
						cfgLogScore = float32(ws.cfgLogEval.evalBytes(morphSrc)) * 0.01
					}
					if cfgLogScore == 0 && decViewActive && ws.cv.urlEncBytes >= 3 && len(normView) >= 24 && st.HasAnyActiveByte(true, &maskCfgLogCand) && (!ws.gateDocumentLexers || possibleLogDocument(st, true, normView)) {
						cfgLogScore = float32(ws.cfgLogEval.evalBytes(normView)) * 0.01
					}
				}
			}
			if cfgLogScore >= 0.80 {
				for d := 24; d <= 39; d++ {
					v2[d] *= 0.10
				}
				for d := 64; d <= 75; d++ {
					v2[d] *= 0.10
				}
				for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
					v2[d] *= 0.10
				}
				v2[DimStructuredLike] = 0.68
				if v2[DimWeirdWhitespace] < 0.34 {
					v2[DimWeirdWhitespace] = 0.34
				} else if v2[DimWeirdWhitespace] > 0.44 {
					v2[DimWeirdWhitespace] = 0.44
				}
				if v2[DimEscapeDensity] > 0.18 {
					v2[DimEscapeDensity] = 0.18
				}
				if v2[DimNaturalTextLike] < 0.38 {
					v2[DimNaturalTextLike] = 0.38
				} else if v2[DimNaturalTextLike] > 0.50 {
					v2[DimNaturalTextLike] = 0.50
				}
				if v2[DimQuoteImbalance] > 0.20 {
					v2[DimQuoteImbalance] = 0.20
				}
				v2[DimCommentNullSignal] *= 0.15
				v2[DimURIPathLike] *= 0.20
				v2[DimAlphaIdentPurity] *= 0.20
				v2[DimNumericPurity] *= 0.20
				v2[DimNestedEncodeDepth] = 0
				if v2[DimURLEncodeDensity] < 0.70 {
					v2[DimURLEncodeDensity] *= 0.20
				}
				v2[Dim2xSuppressProse] = 0.64
				v2[Dim2xSuppressCleanStruct] = 0.74
			}
		}
	}

	// ==================== Group 1E [60..63]: Traffic Context, System Config & Unicode Evasion ====================
	var maxExploitPrim float32
	for d := 24; d <= 39; d++ {
		if v2[d] > maxExploitPrim {
			maxExploitPrim = v2[d]
		}
	}
	for d := 64; d <= 75; d++ {
		if v2[d] > maxExploitPrim {
			maxExploitPrim = v2[d]
		}
	}
	for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
		if v2[d] > maxExploitPrim {
			maxExploitPrim = v2[d]
		}
	}

	reconScore := getChain(ids.reconScanner)
	if reconScore > 0 {
		if regexRuleScore >= 0.80 || cfgLogScore >= 0.80 || isCleanMinJS || isCleanSrcCode || outSum.docArticleSignal >= 0.50 {
			reconScore *= 0.10
		} else if maxExploitPrim >= 0.70 || v2[DimPrimSSRFNetScheme] >= 0.70 {
			reconScore *= 0.18
		}
	}
	v2[DimReconScannerSignal] = reconScore

	crawlerRaw := maxF32(getChain(ids.crawlerAgent), getChain(ids.crawlerRobots))
	if crawlerRaw > 0 {
		if maxExploitPrim >= 0.45 || reconScore >= 0.65 || regexRuleScore >= 0.80 {
			crawlerRaw = 0
		}
	}
	v2[DimCrawlerBotSignal] = crawlerRaw
	if crawlerRaw >= 0.70 && crlfScore < 0.70 {
		v2[DimWeirdWhitespace] *= 0.15
	}

	if cleanSystemd {
		v2[DimBenignConfigSysSignal] = 0.94
	} else if cfgLogScore >= 0.80 {
		v2[DimBenignConfigSysSignal] = 0.90
	} else if openAPIRef && maxExploitPrim < 0.35 {
		v2[DimBenignConfigSysSignal] = 0.88
	}

	if ws.cv.evasionUnicodeHits > 0 {
		v2[DimEvasionUnicodeSplit] = clamp01(float64(ws.cv.evasionUnicodeHits) / 3.0)
	}

	// ==================== Benign Genre Suppressors [76..81] ====================
	var maxCorePrim float32
	for d := 25; d <= 38; d++ {
		if v2[d] > maxCorePrim {
			maxCorePrim = v2[d]
		}
	}
	for d := 64; d <= 75; d++ {
		if v2[d] > maxCorePrim {
			maxCorePrim = v2[d]
		}
	}
	for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
		if v2[d] > maxCorePrim {
			maxCorePrim = v2[d]
		}
	}
	if reconScore > maxCorePrim {
		maxCorePrim = reconScore
	}

	// 77: suppress_minified_js
	if isCleanMinJS && wsExecIn < 0.70 && !flagHardJavaSorted && v2[DimPrimPathTraversal] == 0 && v2[DimPrimSSRFNetScheme] < 0.5 && jndiScore == 0 && !(getChain(ids.sstiExprGadget) >= 0.75 && getChain(ids.sstiReflect) >= 0.70) {
		v2[Dim2xSuppressMinifiedJS] = clamp01(0.72 + float64(outSum.minJSSignal)*0.28)
		v2[DimNaturalTextLike] *= 0.25
	}
	// 78: suppress_source_code
	if isCleanSrcCode && wsExecIn < 0.70 && !flagHardJavaSorted && v2[DimPrimPromptInj] < 0.45 && v2[DimPrimPathTraversal] < 0.35 && jndiScore == 0 && !(getChain(ids.sstiExprGadget) >= 0.75 && getChain(ids.sstiReflect) >= 0.70) {
		v2[Dim2xSuppressSourceCode] = clamp01(0.72 + float64(outSum.sourceCodeSignal)*0.28)
		v2[DimNaturalTextLike] *= 0.25
	}
	// 79: suppress_article_html
	if validUTF8 && regexRuleScore < 0.80 && cfgLogScore < 0.80 && v2[DimPrimPromptInj] < 0.28 && v2[Dim2xEvasionPackerObfusc] < 0.30 {
		if authenticFencedDoc {
			dampBenignDocumentPrimitives(&v2)
			v2[Dim2xSuppressArticleHTML] = 0.95
			v2[Dim2xSuppressProse] = 0.88
		} else if outSum.docArticleSignal >= 0.50 && v2[DimPrimXSSEventProto] == 0 && v2[DimPrimXXEEntity] == 0 &&
			getChain(ids.xssDangerTagSink) < 0.70 && getChain(ids.xssScriptOpen) == 0 &&
			wsExecIn < 0.70 && getChain(ids.webshellPHP) < 0.70 && dJava < 0.75 && dPHPPy < 0.75 &&
			(v2[DimNaturalTextLike] >= 0.30 || st.Freq['\n'] >= 2 || (!rawOnly && st.NormNewlines >= 2) || outSum.docArticleSignal >= 0.72) {
			v2[Dim2xSuppressArticleHTML] = clamp01(0.76 + float64(outSum.docArticleSignal)*0.22)
		}
	}
	// 76: suppress_prose
	if !isExplicitSelectStarStmt && validUTF8 && regexRuleScore < 0.80 && cfgLogScore < 0.80 && crawlerRaw < 0.70 && v2[DimPrimPromptInj] < 0.25 && maxCorePrim < 0.38 && v2[DimQuoteImbalance] < 0.48 &&
		v2[DimCommentNullSignal] < 0.25 && v2[Dim2xEvasionPackerObfusc] < 0.30 && v2[Dim2xFormatProtoAnomaly] < 0.30 {
		decCleanProse := ws.cv.urlEncBytes >= 3 && maxCorePrim == 0 && v2[DimPrimSQLDML] == 0 &&
			v2[DimNaturalTextLike] >= 0.72 && !st.HasAnyActiveByte(!rawOnly, &maskDecCleanProseInvalid)
		if ((spaces >= 4 || (!rawOnly && st.NormBlanks >= 4)) && outSum.proseSignal >= 0.33) ||
			(v2[DimNaturalTextLike] >= 0.68 && v2[DimSymbolDensity] < 0.14) || decCleanProse {
			if v2[Dim2xSuppressProse] < 0.94 {
				v2[Dim2xSuppressProse] = 0.94
			}
			if decCleanProse {
				v2[DimNestedEncodeDepth] = 0
				v2[DimURLEncodeDensity] *= 0.25
			}
		}
	}
	// 80: suppress_safe_uri
	var safeURIPunctOK bool
	if rawOnly {
		safeURIPunctOK = quotesSingle == 0 && quotesTick == 0 && st.Freq['<']+st.Freq['>']+st.Freq['|'] == 0
	} else {
		safeURIPunctOK = !st.HasAnyActiveByte(true, &maskSafeURIInvalid)
	}
	if regexRuleScore < 0.80 && cfgLogScore < 0.80 && crlfScore < 0.70 && reconScore < 0.50 && v2[DimPrimSSRFNetScheme] == 0 && v2[DimPrimPathTraversal] == 0 && v2[DimPrimXSSEventProto] == 0 &&
		v2[DimPrimXSSTagDOM] == 0 && v2[DimQuoteImbalance] < 0.45 && redirScore == 0 && maxCorePrim == 0 && v2[DimPrimSQLDML] < 0.35 &&
		obfSSRF == 0 && safeURIPunctOK && !flagTmplDelims {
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
		normIsHTTP := noSpaces && ws.sc.TrackHasFlag(activeTr, flags.uriSchemeHTTP)
		normIsCleanPath := trimSt.TrimLen >= 4 && ws.sc.TrackHasFlag(activeTr, flags.cleanSingleSlashPath) &&
			slashCnt >= 2 && noSpaces && v2[DimPrimSensitivePath] == 0
		if (v2[DimURIPathLike] >= 0.85 || normIsHTTP || normIsCleanPath) && !ws.sc.TrackHasFlag(activeTr, flags.trimPfxDoubleSlash) {
			v2[Dim2xSuppressSafeURI] = 0.92
		} else if checkEmailOrTS && isCleanEmailOrTimestampTrack(ws.sc, activeTr, eng) {
			v2[Dim2xSuppressSafeURI] = 0.95
		}
	}
	// 81: suppress_clean_struct
	if regexRuleScore < 0.80 && cfgLogScore < 0.80 && !flagTmplDelims && maxCorePrim == 0 && v2[DimPrimSQLDML] < 0.35 && v2[DimPrimPromptInj] == 0 && dJava == 0 && dPHPPy == 0 &&
		v2[Dim2xEvasionPackerObfusc] == 0 && v2[Dim2xFormatProtoAnomaly] == 0 && jwtTamper == 0 && v2[Dim2xSuppressArticleHTML] < 0.60 {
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

	// 82: multi_prim_confirm & 83: short_probe_risk
	var maxSupp float32
	for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
		if v2[d] > maxSupp {
			maxSupp = v2[d]
		}
	}
	if v2[DimCrawlerBotSignal] > maxSupp {
		maxSupp = v2[DimCrawlerBotSignal]
	}
	if v2[DimBenignConfigSysSignal] > maxSupp {
		maxSupp = v2[DimBenignConfigSysSignal]
	}
	maxAtk := maxF32(maxExploitPrim, reconScore)
	breakout := math.Max(
		math.Max(float64(v2[DimQuoteImbalance]), float64(v2[DimNestedEncodeDepth])),
		math.Max(float64(v2[DimWeirdWhitespace]), float64(v2[DimCommentNullSignal])),
	)
	if maxSupp < 0.35 && maxAtk >= 0.35 {
		v2[Dim2xMultiPrimConfirm] = clamp01(math.Sqrt(float64(maxAtk)*math.Max(breakout, 0.45)) * (1.0 - float64(maxSupp)))
		if (v2[DimPrimSensitivePath] >= 0.80 || v2[DimPrimPathTraversal] >= 0.70) && v2[Dim2xMultiPrimConfirm] < 0.76 {
			v2[Dim2xMultiPrimConfirm] = 0.76
		}
		if maxAtk >= 0.70 {
			v2[DimAlphaIdentPurity] *= 0.15
		}
	}
	if len(morphSrc) <= 20 && maxAtk >= 0.65 && maxSupp < 0.30 {
		v2[Dim2xShortProbeRisk] = 0.90
	}

	// ==================== Grey-Box Spectrum [40..47] & Opaque Sketch [48..59] ====================
	if n > 1 {
		var bgPtr *[ragel.MaxCategories][ragel.MaxCategories]uint16
		if !zeroChains {
			bgPtr = bg
		}
		projectSyntaxSpectrum(&st.Trans, n-1, bgPtr, v2[TransitionDimStart:TransitionDimStart+TransitionDimCount])
	}

	if decViewActive {
		copy(v2[SketchDimStart:SketchDimStart+SketchDimCount], st.NormSketch12[:])
	} else {
		copy(v2[SketchDimStart:SketchDimStart+SketchDimCount], st.RawSketch12[:])
	}
	if ws.cv.b64Len >= 6 {
		b64Sk := st.B64Sketch12
		if len(morphSrc) < len(seg) {
			b64Sk = preFocusB64Sketch
		}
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

	return v2
}

// projectSyntaxSpectrum projects the 6x6 byte-role Markov transitions together with the
// 12x12 minirehs/ragel operator Bigram transition matrix into the 8 grey-box dimensions [40..47].
// Uses exact zero-sum, pairwise-orthogonal rows from a 36x36 Paley Hadamard matrix and H16 rows.
var hadamard36Masks = [TransitionDimCount]uint64{
	0xd18b3462f, 0xa316a8c5f, 0x462d918bf, 0x8c5b2317d,
	0x2e747462d, 0x5ce868c5b, 0xb9d0518b7, 0x73a0e316d,
}

var hadamard36ColMask [36]uint8
var hadamard36Packed [36]uint64

func init() {
	for t := 0; t < 36; t++ {
		var m uint8
		bit := uint64(1) << uint(t)
		for k := 0; k < TransitionDimCount; k++ {
			if hadamard36Masks[k]&bit != 0 {
				m |= uint8(1) << uint(k)
				hadamard36Packed[t] |= uint64(1) << uint(8*k)
			}
		}
		hadamard36ColMask[t] = m
	}
}

// Each lane counts the positive transitions in one Hadamard row.
// The observed sum can differ from the normalization denominator.
func writePackedSpectrum(packed uint64, sum, total int, dst []float32) {
	scale := 1.5 / float64(maxInt(total, 1))
	for k := range TransitionDimCount {
		v := float64(2*int(byte(packed))-sum) * scale
		dst[k] = float32(min(1.0, max(-1.0, v)))
		packed >>= 8
	}
}

func projectSyntaxSpectrum(trans *[36]int, totalByteTrans int, opBigram *[ragel.MaxCategories][ragel.MaxCategories]uint16, dst []float32) {
	// Every row of hadamard36Masks has exactly 18 +1s and 18 -1s (zero-sum), so the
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
	logSyntax   = ragel.BuildByteSetMask("\n\\")
)

func possibleRegexDocument(st *ragel.StreamStats, decoded bool, data []byte) bool {
	trim, mask := &st.RawTrim, &st.RawByteMask
	if decoded {
		trim, mask = &st.NormTrim, &st.NormByteMask
	}
	// A bare regex needs an escape, a (? group, both anchors, or a
	// character class and a quantifier. A slash delimited expression
	// can also score with a single operator or anchor.
	const group = 1<<'(' | 1<<'?'
	if mask[1]&(1<<('\\'-64)) != 0 || mask[0]&group == group ||
		trim.FirstByte == '^' && trim.LastByte == '$' ||
		mask[1]&(1<<('['-64)) != 0 && st.HasAnyActiveByte(decoded, &classSyntax) {
		return true
	}
	i := trim.FirstNonWS
	if uint(i) >= uint(len(data)) {
		return true
	}
	head := data[i:]
	first := asciiLowerLUT[trim.FirstByte]
	switch first {
	case '/':
		return st.HasAnyActiveByte(decoded, &slashSyntax)
	case 'm':
		if len(head) > 1 && head[1] == '/' {
			return st.HasAnyActiveByte(decoded, &slashSyntax)
		}
	case 'r':
		if trim.LastByte == '}' && sliceHasPrefixASCII(head, "rule ") {
			return true
		}
	case 's':
		if sliceHasPrefixASCII(head, "secrule ") || sliceHasPrefixASCII(head, "secaction ") {
			return true
		}
	}
	const block = 1<<'(' | 1<<';'
	if trim.LastByte == ')' && mask[0]&block == block &&
		(sliceHasPrefixASCII(head, "alert ") || sliceHasPrefixASCII(head, "drop ") ||
			sliceHasPrefixASCII(head, "pass ") || sliceHasPrefixASCII(head, "reject ")) {
		return true
	}
	// The remaining case is a YAML rule containing a standalone
	// expression. With no escapes, the first significant line has to
	// start with a known key, a comment or a list item. Use the same
	// key table as the lexer. A colon and a slash in a URL do not
	// require walking the entire field through that lexer.
	const caret = 1 << ('^' - 64)
	if mask[0]&(1<<':') == 0 || mask[0]&(1<<'/') == 0 &&
		(mask[1]&caret == 0 || mask[0]&(1<<'$') == 0) {
		return false
	}
	if first == '#' || first == '-' {
		return true
	}
	for _, key := range yamlRuleKeyPrefixes {
		if first == key[0] && sliceHasPrefixASCII(head, key) {
			return true
		}
	}
	return false
}

func possibleLogDocument(st *ragel.StreamStats, decoded bool, data []byte) bool {
	trim, mask, spaces := &st.RawTrim, &st.RawByteMask, st.Spaces
	if decoded {
		trim, mask, spaces = &st.NormTrim, &st.NormByteMask, st.NormSpaces
	}
	// The core lexer terminates on either of these even on the JSON
	// unescaped track. Long whitespace gaps can imply a newline.
	if trim.FirstByte == '<' || mask[1]&(1<<('`'-64)) != 0 {
		return false
	}
	if spaces > configPendingSpace || st.HasAnyActiveByte(decoded, &logSyntax) {
		return true
	}
	// Only isStructuredLogLineBounded can score a single line. Inspect
	// fixed prefix positions and the already collected presence mask.
	if uint(trim.FirstNonWS) >= uint(len(data)) {
		return true
	}
	line := data[trim.FirstNonWS:]
	if len(line) < 24 {
		return false
	}
	if mask[1]&(1<<('['-64)) != 0 {
		const access = 1<<' ' | 1<<'-' | 1<<'/' | 1<<'"'
		if trim.FirstByte == '[' || mask[0]&access == access {
			return true
		}
	}
	switch asciiLowerLUT[trim.FirstByte] {
	case '1', '2':
		return line[4] == '-' && line[7] == '-' && line[13] == ':' && line[16] == ':'
	case 't':
		return sliceHasPrefixASCII(line, "ts=20") || sliceHasPrefixASCII(line, "time=")
	case 'l':
		return sliceHasPrefixASCII(line, "level=")
	}
	return line[3] == ' ' && line[6] == ' ' && line[9] == ':' && line[12] == ':'
}

// IsBenignRegexOrRulePayload reports whether s is a well-formed, non-threat regular expression
// pattern (PCRE/RE2/JS/JSON-Schema) or defensive WAF/Suricata/ModSecurity/YARA rule signature.
func IsBenignRegexOrRulePayload(s string) bool {
	if len(s) < 4 {
		return false
	}
	eng := getRulesEngine()
	ws := eng.acquireWorkspace()
	ok := ws.regexDefEval.evalString(s) >= 80
	eng.releaseWorkspace(ws)
	return ok
}

// IsBenignConfigOrLogBlock reports whether s is a clean, non-threat configuration block
// (INI/TOML/YAML/Nginx/.conf), structured application/access log block, or operational text block.
func IsBenignConfigOrLogBlock(s string) bool {
	if len(s) < 24 {
		return false
	}
	eng := getRulesEngine()
	ws := eng.acquireWorkspace()
	ok := ws.cfgLogEval.evalString(s) >= 80
	eng.releaseWorkspace(ws)
	return ok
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

var (
	entropyLog2LUT   [4097]float64
	entropyCLog2CLUT [4097]float64
)

func init() {
	for i := 0; i < 256; i++ {
		b := byte(i)
		switch {
		case (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b >= 0x80:
			syntaxRoleLUT[i] = synAlpha
		case b >= '0' && b <= '9':
			syntaxRoleLUT[i] = synDigit
		case b == '\'' || b == '"' || b == '`':
			syntaxRoleLUT[i] = synQuote
		case b == '(' || b == ')' || b == '[' || b == ']' || b == '{' || b == '}' || b == '<' || b == '>':
			syntaxRoleLUT[i] = synBracket
		case b <= 0x20 || b == 0x7f:
			syntaxRoleLUT[i] = synSpace
		default:
			syntaxRoleLUT[i] = synOp
		}
	}
	for i := 1; i < len(entropyLog2LUT); i++ {
		l := math.Log2(float64(i))
		entropyLog2LUT[i] = l
		entropyCLog2CLUT[i] = float64(i) * l
	}
}

var (
	numericAlphabet = [...]byte{'+', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9'}
	hexUUIDAlphabet = [...]byte{
		'-',
		'0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
		'A', 'B', 'C', 'D', 'E', 'F',
		'a', 'b', 'c', 'd', 'e', 'f',
	}
)

func shannonEntropyNumeric(freq *[64]uint16, total int) float64 {
	if total <= 1 {
		return 0
	}
	var sum float64
	for _, b := range numericAlphabet {
		if c := int(freq[b]); c > 1 {
			sum += entropyCLog2CLUT[c]
		}
	}
	h := entropyLog2LUT[total] - sum/float64(total)
	if h < 0 {
		return 0
	}
	return h
}

func shannonEntropyHexUUID(freq *[104]uint16, total int) float64 {
	if total <= 1 {
		return 0
	}
	var sum float64
	for _, b := range hexUUIDAlphabet {
		if c := int(freq[b]); c > 1 {
			sum += entropyCLog2CLUT[c]
		}
	}
	h := entropyLog2LUT[total] - sum/float64(total)
	if h < 0 {
		return 0
	}
	return h
}

func shannonEntropyMasked(freq *[256]uint16, mask *[4]uint64, total int) float64 {
	if total <= 1 {
		return 0
	}
	var sum float64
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

func computeLocalEntropyJump(src []byte) float32 {
	const win = 24
	if len(src) < win*2 {
		return 0
	}
	minH := 8.0
	maxH := 0.0
	step := 12
	if len(src) > 512 {
		step = len(src) / 32
	}
	log2Win := entropyLog2LUT[win]
	invWin := 1.0 / float64(win)
	var f [256]uint8
	var touched [win]byte
	for start := 0; start+win <= len(src); start += step {
		nt := 0
		seg := src[start : start+win]
		for j := 0; j < win; j++ {
			b := seg[j]
			if f[b] == 0 {
				touched[nt] = b
				nt++
			}
			f[b]++
		}
		var sum float64
		for k := 0; k < nt; k++ {
			b := touched[k]
			c := int(f[b])
			f[b] = 0
			if c > 1 {
				sum += entropyCLog2CLUT[c]
			}
		}
		h := log2Win - sum*invWin
		if h < 0 {
			h = 0
		}
		if h < minH {
			minH = h
		}
		if h > maxH {
			maxH = h
		}
	}
	if maxH <= minH {
		return 0
	}
	return clamp01((maxH - minH) / 5.0)
}

func fillNgramSketch(buf []byte, dst []float32) {
	if len(dst) == SketchDimCount {
		fillNgramSketch12(buf, (*[SketchDimCount]float32)(dst))
		return
	}
	for i := range dst {
		dst[i] = 0
	}
	n := len(buf)
	nb := uint64(len(dst))
	if n == 0 || nb == 0 {
		return
	}
	if n < 3 {
		h := uint64(0x9e3779b97f4a7c15)
		for i := 0; i < n; i++ {
			h = (h ^ uint64(asciiLowerLUT[buf[i]])) * 0xbf58476d1ce4e5b9
		}
		b := int(h % nb)
		if (h>>4)&1 == 0 {
			dst[b] = 1.0
		} else {
			dst[b] = -1.0
		}
		return
	}
	for i := 0; i+2 < n; i++ {
		b0 := uint64(asciiLowerLUT[buf[i]])
		b1 := uint64(asciiLowerLUT[buf[i+1]])
		b2 := uint64(asciiLowerLUT[buf[i+2]])
		g3 := (b0 << 16) | (b1 << 8) | b2
		h := (g3 ^ 0x517cc1b727220a95) * 0xbf58476d1ce4e5b9
		h ^= h >> 27
		h *= 0x94d049bb133111eb
		h ^= h >> 31
		bucket := int(h % nb)
		if (h>>5)&1 == 0 {
			dst[bucket] += 1.0
		} else {
			dst[bucket] -= 1.0
		}
		if i+3 < n {
			g4 := (g3 << 8) | uint64(asciiLowerLUT[buf[i+3]])
			h4 := (g4 ^ 0x9e3779b97f4a7c15) * 0x94d049bb133111eb
			h4 ^= h4 >> 29
			b4 := int(h4 % nb)
			if (h4>>6)&1 == 0 {
				dst[b4] += 0.75
			} else {
				dst[b4] -= 0.75
			}
		}
	}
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

// A hash bit selects the sign of a positive gram weight.
func signedGram(weight float32, bit uint64) float32 {
	return math.Float32frombits(math.Float32bits(weight) | uint32(bit)<<31)
}

// fillNgramSketch12 is the bit-identical, zero-DIVQ specialization of fillNgramSketch for
// SketchDimCount (12): compile-time "% 12" compiles to a 3-cycle magic multiply instead of
// hardware 64-bit DIVQ, and the rolling 3/4-gram window performs 1 LUT lookup per byte instead of 4.
func fillNgramSketch12(buf []byte, dst *[SketchDimCount]float32) {
	*dst = [SketchDimCount]float32{}
	n := len(buf)
	if n == 0 {
		return
	}
	if n < 3 {
		h := uint64(0x9e3779b97f4a7c15)
		for i := 0; i < n; i++ {
			h = (h ^ uint64(asciiLowerLUT[buf[i]])) * 0xbf58476d1ce4e5b9
		}
		b := int(h % SketchDimCount)
		if (h>>4)&1 == 0 {
			dst[b] = 1.0
		} else {
			dst[b] = -1.0
		}
		return
	}
	g3 := (uint64(asciiLowerLUT[buf[0]]) << 16) | (uint64(asciiLowerLUT[buf[1]]) << 8) | uint64(asciiLowerLUT[buf[2]])
	for i := 3; i < n; i++ {
		h := (g3 ^ 0x517cc1b727220a95) * 0xbf58476d1ce4e5b9
		h ^= h >> 27
		h *= 0x94d049bb133111eb
		h ^= h >> 31
		bucket := int(h % SketchDimCount)
		dst[bucket] += signedGram(1, h>>5)
		g4 := (g3 << 8) | uint64(asciiLowerLUT[buf[i]])
		h4 := (g4 ^ 0x9e3779b97f4a7c15) * 0x94d049bb133111eb
		h4 ^= h4 >> 29
		b4 := int(h4 % SketchDimCount)
		dst[b4] += signedGram(.75, h4>>6)
		g3 = g4 & 0xffffff
	}
	h := (g3 ^ 0x517cc1b727220a95) * 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	bucket := int(h % SketchDimCount)
	dst[bucket] += signedGram(1.0, h>>5)
	var sq float64
	for i := 0; i < SketchDimCount; i++ {
		x := dst[i]
		sq += float64(x * x)
	}
	if sq > 1e-12 {
		inv := float32(1.0 / math.Sqrt(sq))
		for i := 0; i < SketchDimCount; i++ {
			dst[i] *= inv
		}
	}
}
