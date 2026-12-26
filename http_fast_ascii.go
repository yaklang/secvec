//go:build minirehs_regions

package secvec

import (
	"bytes"
	"math"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// disableFastHTTPASCII and disableExtendedFastScalar are toggled only in
// differential unit tests to verify 0.0 ULP bit-for-bit vector, rank, window,
// and detection parity against full RegionScanner batch execution.
var (
	disableFastHTTPASCII      bool
	disableExtendedFastScalar bool
)

func buildFastASCIIRejectFlags(e *payloadRulesEngine) [ragel.FlagWords]uint64 {
	m := e.textReject
	if id := e.flags.httpExecutable; id != 0 && id>>6 < ragel.FlagWords {
		m[id>>6] |= uint64(1) << (id & 63)
	}
	return m
}

func buildFastB64RejectFlags(e *payloadRulesEngine) [ragel.FlagWords]uint64 {
	var m [ragel.FlagWords]uint64
	if id := e.flags.javaSerMagic; id != 0 && id>>6 < ragel.FlagWords {
		m[id>>6] |= uint64(1) << (id & 63)
	}
	return m
}

func fastAbsentClassical(flags *[ragel.FlagWords]uint64, e *payloadRulesEngine, shape bool) (absent classicalPlan) {
	if !shape {
		const base = checkEncoded | checkExpression | checkAuthority | checkStructure
		if hasFastFlag(flags, e.flags.classicalMarkup) {
			return base
		}
		return base | checkMarkupAuth
	}
	if !hasFastFlag(flags, e.flags.classicalEncoded) {
		absent |= checkEncoded
	}
	if !hasFastFlag(flags, e.flags.classicalAuthority) {
		absent |= checkAuthority
	}
	if !hasFastFlag(flags, e.flags.classicalExpr) {
		absent |= checkExpression
	}
	if !hasFastFlag(flags, e.flags.classicalObject) {
		absent |= checkStructure
	}
	if !hasFastFlag(flags, e.flags.classicalMarkup) {
		absent |= checkMarkupAuth
	}
	return absent
}

// verifyCleanFastPublicHTTPURL proves in O(1) that an http:// or https:// URL
// whose single authority separator was captured at authEnd leaves
// uriAuthTrackState (obfSSRFRisk, obfRedirRisk) and uriRedirTrackState
// (bareOpenRedirScore) identically zero. Any non-standard authority, IP/numeric
// host, userinfo '@', bracket, backslash, space, or internal/rebinding domain
// returns false so RegionScanner runs full sub-machine evaluation.
func verifyCleanFastPublicHTTPURL(raw []byte, authEnd int, rawMask *[4]uint64) bool {
	if len(raw) < 6 || len(raw) > 4096 {
		return false
	}
	if rawMask[0]&(1<<' '|1<<'\''|1<<'"'|1<<'<'|1<<'>') != 0 ||
		rawMask[1]&(1<<('@'&63)|1<<('['&63)|1<<('\\'&63)|1<<(']'&63)) != 0 {
		return false
	}
	s := raw
	if eq := findByte(s[:minInt(len(s), 17)], '='); eq > 0 && eq <= 16 {
		keyOK := true
		for i := 0; i < eq; i++ {
			c := s[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
				keyOK = false
				break
			}
		}
		if keyOK {
			s = s[eq+1:]
			if authEnd > 0 {
				authEnd -= eq + 1
			}
		}
	}
	if authEnd == 0 {
		// uriAuthTrackState is inactive; evalBareOpenRedir returns 0 immediately
		// whenever trimmed s does not begin with '/' or 'h'/'H'.
		return len(s) > 0 && s[0] != '/' && (s[0]|0x20) != 'h'
	}
	if len(s) < 11 {
		return false
	}
	if !((authEnd == 8 && sliceHasPrefixASCII(s, "https://")) ||
		(authEnd == 7 && sliceHasPrefixASCII(s, "http://"))) {
		return false
	}
	rest := s[authEnd:]
	if len(rest) < 4 || rest[0] == '/' {
		return false
	}
	authLen := len(rest)
	for i, c := range rest {
		if c == '/' || c == '?' || c == '#' {
			authLen = i
			break
		}
		if c == ')' || c == '}' || c == ',' || c == ';' {
			return false
		}
	}
	host := rest[:authLen]
	if colon := findLastByte(host, ':'); colon >= 0 {
		port := host[colon+1:]
		if len(port) == 0 || len(port) > 5 {
			return false
		}
		for _, pb := range port {
			if pb < '0' || pb > '9' {
				return false
			}
		}
		host = host[:colon]
	}
	if len(host) < 4 || len(host) > 128 || host[0] == '.' || host[0] == '-' ||
		host[len(host)-1] == '.' || host[len(host)-1] == '-' {
		return false
	}
	lastDot := -1
	prevDot := false
	for i, c := range host {
		if c == '.' {
			if prevDot {
				return false
			}
			prevDot = true
			lastDot = i
			continue
		}
		prevDot = false
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	if lastDot <= 0 || lastDot+2 >= len(host) {
		return false
	}
	for _, c := range host[lastDot+1:] {
		if !isASCIIAlphaByte(c) {
			return false
		}
	}
	if sliceHasSuffixASCII(host, ".nip.io") || sliceHasSuffixASCII(host, ".sslip.io") ||
		sliceHasSuffixASCII(host, ".xip.io") || sliceHasSuffixASCII(host, ".localtest.me") ||
		sliceHasSuffixASCII(host, ".lvh.me") || sliceHasSuffixASCII(host, ".vcap.me") ||
		sliceHasSuffixASCII(host, ".localhost") || sliceHasSuffixASCII(host, ".local") ||
		sliceHasSuffixASCII(host, ".internal") || sliceEqualASCII(host, "metadata.goog") {
		return false
	}
	return true
}

func hasFastFlag(flags *[ragel.FlagWords]uint64, id ragel.FlagID) bool {
	return id>>6 < ragel.FlagWords && (flags[id>>6]&(uint64(1)<<(id&63))) != 0
}

func hasAnyFastFlagDirty(flags, mask *[ragel.FlagWords]uint64, dirty uint32) bool {
	for m := dirty; m != 0; m &= m - 1 {
		i := bits.TrailingZeros32(m)
		if (flags[i] & mask[i]) != 0 {
			return true
		}
	}
	return false
}

func (w *HTTPRegionWorkspace) tryProjectFastHTTPASCII(
	index int,
	raw []byte,
	skipSubs uint64,
	cache *headerProjectionCache,
	memo *valueMemo,
	probeValues bool,
	v2 *PVec2x,
	outWin *ragel.SyntaxWindow,
	pending *pendingSpectrum,
) ([]byte, bool) {
	if disableFastHTTPASCII {
		return nil, false
	}
	n := len(raw)
	if n == 0 || n > 768 || raw[0] < 0x20 || raw[0] > 0x7e || raw[n-1] < 0x20 || raw[n-1] > 0x7e ||
		n > w.decodeLimit() || w.refocus || w.audit.contentMin() != 0 || w.content.mode != ContentOff ||
		memo != nil || probeValues || w.structure != nil ||
		w.budget.business != nil || w.budget.fold.original != nil {
		return nil, false
	}
	b := &w.frame.batch
	f := &b.slots[index]
	if f.loc != LocHeader && f.loc != LocCookie && (raw[0] == '<' || raw[0] == '\'' || raw[0] == ';' || raw[0] == '$' || raw[0] == '(') {
		return nil, false
	}
	m := &w.views.fields[index]
	if m.container == httpMultipart || m.dotQuote || (m.argument != 0 && m.argument != ragel.SyntaxJSON) || m.filename || m.truncated || m.noTrack {
		return nil, false
	}
	if (f.loc == LocBody || f.loc == LocQuery) && selectionPrefix(f.value, m) {
		return nil, false
	}
	if !m.identifier && classicalKeyMayChangeView(f.name) {
		return nil, false
	}
	if n >= 16 && (f.loc == LocQuery || f.loc == LocBody) && m.component == httpValueOnly && !m.identifier {
		switch f.name {
		case "prompt", "user_prompt", "user_message":
			return nil, false
		case "content", "text":
			if m.inputRole == userInput {
				return nil, false
			}
		}
	}
	if f.loc == LocHeader && n >= 8 && n == len(f.value) &&
		m.component == httpValueOnly && m.container == httpOpaque &&
		!m.broken && !m.overflow && !m.conflict && !m.identifier {
		if f.name == "user-agent" || recurringHeader(f.name) {
			return nil, false
		}
	}
	literalPlus := w.context.screen && f.loc != LocPath && f.loc != LocCookie
	jsonString := w.context.screen && f.loc == LocBody && m.quotedRecord && !w.legacyJSONStrings &&
		m.container == httpJSON && m.component == httpValueOnly && !m.literal &&
		!m.broken && !m.conflict && !m.overflow && !m.identifier && n == len(f.value)

	e := w.engine
	tables := getHTTPFastScalarTables(e)
	fs := w.ensureFast()
	outNorm, usedKeys, pkBytes, ok := e.prog.TryScanHTTPFieldASCIIWithScratch(
		raw,
		&syntaxRoleLUT,
		w.collectWindows,
		w.deferRawSketch && pending != nil,
		literalPlus,
		jsonString,
		&tables.fastASCIIReject,
		&tables.fastB64Reject,
		skipSubs,
		fs,
	)
	if !ok {
		return nil, false
	}
	outSt := &fs.Stats
	if outSt.Backslashes != 0 || outSt.NullBytes != 0 || outSt.Ctrls != 0 || !outSt.ValidUTF8 ||
		(outSt.RawByteMask[0]&0xffffffff) != 0 || (outSt.RawByteMask[1]>>63) != 0 ||
		(outSt.HasDecoded && (!outSt.NormValidUTF8 || (outSt.NormByteMask[0]&0xffffffff) != 0 || (outSt.NormByteMask[1]>>63) != 0)) {
		return nil, false
	}
	rawRegs, decRegs := &fs.RawRegs, &fs.DecRegs
	rawFlags, decFlags := &fs.RawFlags, &fs.DecFlags
	if fs.RawRegsDirty || fs.DecRegsDirty {
		if rawRegs[e.regs.activeMarkup]|rawRegs[e.regs.attributeEnd]|
			decRegs[e.regs.activeMarkup]|decRegs[e.regs.attributeEnd] != 0 {
			return nil, false
		}
		if rawRegs[e.regs.obfSSRFRisk]|rawRegs[e.regs.obfRedirRisk]|rawRegs[e.regs.bareOpenRedirScore]|
			decRegs[e.regs.obfSSRFRisk]|decRegs[e.regs.obfRedirRisk]|decRegs[e.regs.bareOpenRedirScore] != 0 {
			return nil, false
		}
	}
	if outSt.URLEncBytes > 0 && n >= 16 && (f.loc == LocQuery || m.container == httpForm) &&
		(browserRegionPrefix(raw) || sliceHasPrefixASCII(raw, "%3c")) {
		return nil, false
	}
	if docCtxEOFCandidateASCII(raw, &outSt.RawByteMask) ||
		(outSt.HasDecoded && docCtxEOFCandidateASCII(outNorm, &outSt.NormByteMask)) {
		return nil, false
	}
	if (fs.RawRegsDirty && rawRegs[e.regs.uriAuthorityEnd] != 0) || hasFastFlag(rawFlags, e.flags.urlAuthCue) {
		if !verifyCleanFastPublicHTTPURL(raw, int(rawRegs[e.regs.uriAuthorityEnd]), &outSt.RawByteMask) {
			return nil, false
		}
	}
	if outSt.HasDecoded && ((fs.DecRegsDirty && decRegs[e.regs.uriAuthorityEnd] != 0) || hasFastFlag(decFlags, e.flags.urlAuthCue)) {
		if !verifyCleanFastPublicHTTPURL(outNorm, int(decRegs[e.regs.uriAuthorityEnd]), &outSt.NormByteMask) {
			return nil, false
		}
	}
	if pending != nil {
		pending.grams = nil
		pending.normalizedKeys = false
		pending.packedKeyBytes = 0
		if len(usedKeys) > 0 {
			pending.grams = usedKeys
			pending.normalizedKeys = outSt.HasDecoded
			pending.packedKeyBytes = pkBytes
		}
	}
	if !w.projectFastASCIIToken(raw, outNorm, outSt, fs.Entropy, rawFlags, decFlags, fs.DirtyRawFlags, fs.DirtyDecFlags, v2, pending) {
		clear(v2[:Dim2xHasHTTPCtx])
		if pending != nil {
			*pending = pendingSpectrum{}
		}
		return nil, false
	}
	*outWin = outSt.SyntaxWindow
	return outNorm, true
}

func (w *HTTPRegionWorkspace) projectFastASCIIToken(
	raw []byte,
	norm []byte,
	st *ragel.StreamStats,
	rawEnt float64,
	rawFlags *[ragel.FlagWords]uint64,
	decFlags *[ragel.FlagWords]uint64,
	dirtyRaw uint32,
	dirtyDec uint32,
	v2 *PVec2x,
	pending *pendingSpectrum,
) bool {
	eng := w.engine
	n := len(raw)
	dec := st.HasDecoded

	rawShape := hasAnyFastFlagDirty(rawFlags, &eng.wordReject, dirtyRaw)
	if !dec && st.B64Len == 0 && !rawShape && !st.HasAnyRawByte(&nonFieldWord) {
		needWordClassical := (n >= 28 && hasPharFooterMarker(raw)) ||
			(n >= 8 && hasACEDPrefix(raw)) ||
			(n >= 6 && st.RawByteMask[0]&(1<<'.') != 0 && (hasFastFlag(rawFlags, eng.flags.classicalMarkup) || mayHaveRuntimeFactory(st.RawByteMask, n)))
		if needWordClassical {
			absent := fastAbsentClassical(rawFlags, eng, false)
			if cm, ok := inspectClassicalField(raw, st.RawByteMask, true, absent); ok || cm != (classicalInspectMatch{}) {
				return false
			}
		}
		projectFastByteStats(eng, st, rawEnt, rawFlags, n, v2)
		if v2[DimB64JWTLike] >= .85 && st.RawTrim.LastByte != '.' {
			v2[Dim2xSuppressCleanStruct] = .95
		}
		projectSpectrum(v2, st, n, nil, false, nil, pending)
		return true
	}

	if st.Backslashes != 0 || st.RawTrim.LastByte == '#' || (dec && st.NormTrim.LastByte == '#') {
		return false
	}
	if fieldDocumentCandidate(st, false, raw) || (dec && fieldDocumentCandidate(st, true, norm)) {
		return false
	}
	const entities = 1<<'&' | 1<<'#'
	if !dec || st.RawByteMask[0]&entities == entities {
		if gm, ok := inspectGhostBitsWithStats(raw, false, true, st); ok || gm != (ghostBitsMatch{}) {
			return false
		}
	}
	if cm, ok := inspectClassicalField(raw, st.RawByteMask, true, fastAbsentClassical(rawFlags, eng, rawShape)); ok || cm != (classicalInspectMatch{}) {
		return false
	}
	var decShape bool
	if dec {
		decShape = hasAnyFastFlagDirty(decFlags, &eng.wordReject, dirtyDec)
		if cm, ok := inspectClassicalField(norm, st.NormByteMask, true, fastAbsentClassical(decFlags, eng, decShape)); ok || cm != (classicalInspectMatch{}) {
			return false
		}
	}

	projectFastByteStats(eng, st, rawEnt, rawFlags, n, v2)
	projectFastEncodingAndDelimiters(eng, st, rawFlags, n, v2)
	if rawShape {
		v2[DimStructuredLike] = computeFastStructuredLike(st, false, rawFlags, eng)
	}
	if decShape {
		v2[DimStructuredLike] = maxF32(v2[DimStructuredLike], computeFastStructuredLike(st, true, decFlags, eng))
	}
	if rawShape || st.Slashes >= 2 {
		v2[DimURIPathLike] = computeFastURIPathLike(st, rawFlags, eng)
	}
	if st.Spaces != 0 {
		v2[DimNaturalTextLike] = computeNaturalTextLike(n, true, 0, st.Alphas, st.Vowels, st.Spaces, st.Symbols)
	}
	if dec {
		projectFastNormalizedText(st, v2)
	}
	if v2[DimQuoteImbalance] < .48 {
		suppressPlainText(st, dec, st.URLEncBytes >= 3, false, v2)
	}
	if (rawShape || decShape) && v2[DimQuoteImbalance] < .45 {
		activeFlags := rawFlags
		if dec {
			activeFlags = decFlags
		}
		suppressFastSafeURI(st, dec, activeFlags, eng, v2)
	}
	suppressCleanStructure(st, v2)
	var b64 *[SketchDimCount]float32
	if st.B64Len >= 6 {
		b64 = &st.B64Sketch12
	}
	projectSpectrum(v2, st, n, nil, dec, b64, pending)
	return true
}

func projectFastNormalizedText(st *ragel.StreamStats, v2 *PVec2x) {
	if v2[DimStructuredLike] < 0.50 && (st.NormByteMask[0]&(uint64(1)<<' ')) != 0 &&
		v2[DimNaturalTextLike] < 0.72 && !st.HasAnyActiveByte(true, &maskDecNatInvalid) {
		if nt := computeNaturalTextLike(st.NormLen, true, 0, st.NormAlphas, st.NormVowels, st.NormSpaces, st.NormSymbols); nt > v2[DimNaturalTextLike] {
			v2[DimNaturalTextLike] = nt
		}
	}
}

func projectFastByteStats(
	eng *payloadRulesEngine,
	st *ragel.StreamStats,
	rawEnt float64,
	flags *[ragel.FlagWords]uint64,
	n int,
	v2 *PVec2x,
) {
	half := n / 2
	digits, alphas, uppers, lowers, b64Chars := st.Digits, st.Alphas, st.Uppers, st.Lowers, st.B64Chars
	symbols, distinctSyms := st.Symbols, st.DistinctSyms
	caseFlips, alphaAdj, repeatAdj, periodicAdj, tokenSwitches := st.CaseFlips, st.AlphaAdj, st.RepeatAdj, st.PeriodicAdj, st.TokenSwitches
	fn := float64(n)
	f := &eng.flags
	trimLen := st.RawTrim.TrimLen

	// 1. DimNumericPurity
	switch {
	case trimLen == 0:
		v2[DimNumericPurity] = 0
	case hasFastFlag(flags, f.morphBoolLit):
		v2[DimNumericPurity] = 0.80
	case hasFastFlag(flags, f.morphPureInt):
		v2[DimNumericPurity] = 1.0
	case hasFastFlag(flags, f.morphPureFloat):
		v2[DimNumericPurity] = 0.90
	case digits == 0 || alphas > 0 || symbols > 1:
		v2[DimNumericPurity] = clamp01(0.25 * float64(digits) / fn)
	default:
		v2[DimNumericPurity] = clamp01(0.42 * float64(digits) / fn)
	}

	// 2. DimAlphaIdentPurity
	switch {
	case trimLen == 0 || alphas == 0:
		v2[DimAlphaIdentPurity] = 0
	case hasFastFlag(flags, f.morphPureAlpha):
		v2[DimAlphaIdentPurity] = 1.0
	case hasFastFlag(flags, f.morphCleanIdent):
		if trimLen >= 16 && digits*2 >= trimLen {
			v2[DimAlphaIdentPurity] = 0.35
		} else {
			v2[DimAlphaIdentPurity] = 0.85
		}
	case trimLen <= 4 && symbols == 1 && st.Freq['.'] == 1 && alphas >= 1 && alphas+digits+1 == trimLen:
		v2[DimAlphaIdentPurity] = 0.85
	case symbols == 0 && digits == 0 && st.Spaces > 0 && alphas+st.Spaces == n:
		v2[DimAlphaIdentPurity] = 0.65
	default:
		v2[DimAlphaIdentPurity] = clamp01(0.35 * float64(alphas) / fn)
	}

	// 3. DimHashLike
	switch {
	case hasFastFlag(flags, f.morphStandardUUID):
		v2[DimHashLike] = 1.0
	case trimLen >= 16 && hasFastFlag(flags, f.morphPureHex) && digits > 0 && alphas > 0:
		switch trimLen {
		case 16, 24, 32, 40, 48, 56, 64, 96, 128:
			v2[DimHashLike] = 0.98
		default:
			if trimLen%2 == 0 {
				v2[DimHashLike] = 0.80
			}
		}
	}

	// 4. DimB64JWTLike
	if hasFastFlag(flags, f.morphTrailingDotJWT) || hasFastFlag(flags, f.morphJWTBody) {
		tokenLen := n - st.Spaces
		if st.RawTrim.FirstByte|0x20 == 'b' {
			tokenLen -= len("Bearer")
		}
		if tokenLen >= 12 {
			v2[DimB64JWTLike] = 1.0
		}
	} else if trimLen >= 12 && b64Chars == n && uppers > 0 && lowers > 0 {
		hasEqSuf := st.RawTrim.LastByte == '='
		if digits > 0 || hasEqSuf {
			score := 0.72
			if trimLen%4 == 0 {
				score += 0.18
			}
			if hasEqSuf {
				score += 0.10
			}
			v2[DimB64JWTLike] = clamp01(score)
		} else if trimLen >= 24 && trimLen%4 == 0 && uppers >= 4 && lowers >= 8 && (st.B64Len >= 12 || caseFlips >= 6) {
			v2[DimB64JWTLike] = 0.90
		}
	}
	if v2[DimB64JWTLike] >= 0.85 && v2[DimAlphaIdentPurity] > 0.28 {
		v2[DimAlphaIdentPurity] = 0.28
	}

	// Group 1B [8..15]
	if n < len(scalarLenLog) {
		v2[DimPayloadLenLog] = scalarLenLog[n]
	} else {
		v2[DimPayloadLenLog] = clampScalar01(math.Log1p(fn) / math.Log1p(4096.0))
	}
	v2[DimShannonEntropy] = clampScalar01(rawEnt / 8.0)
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

func projectFastEncodingAndDelimiters(
	eng *payloadRulesEngine,
	st *ragel.StreamStats,
	flags *[ragel.FlagWords]uint64,
	n int,
	v2 *PVec2x,
) {
	if st.URLEncBytes > 0 {
		v2[DimURLEncodeDensity] = clamp01(float64(st.URLEncBytes) / math.Max(float64(n), 1.0) * 1.5)
	}
	nestScore := float64(st.NestedLayers) * 0.45
	if st.B64Len >= 8 && v2[DimB64JWTLike] < 0.85 {
		nestScore += 0.25
	}
	if nestScore > 0 {
		v2[DimNestedEncodeDepth] = clamp01(nestScore)
	}
	quotesSingle, quotesDouble, quotesTick := st.QuotesSingle, st.QuotesDouble, st.QuotesTick
	totalQuotes := quotesSingle + quotesDouble + quotesTick
	quoteScore := float64(totalQuotes) / math.Max(float64(n), 8.0) * 2.4
	if st.LexUnclosedQuote {
		if !(quotesSingle == 1 && quotesDouble == 0 && quotesTick == 0 && st.Spaces >= 2 &&
			hasFastFlag(flags, eng.flags.morphApostropheProse)) {
			quoteScore += 0.58
		}
	} else if quoteScore > 0.42 {
		quoteScore = 0.42
	}
	v2[DimQuoteImbalance] = clamp01(quoteScore)
	v2[DimBracketNesting] = clamp01(float64(minInt(st.RawMaxBracketNest, 4))*0.14 + float64(st.LexBracketImb)*0.28)
}

func computeFastStructuredLike(st *ragel.StreamStats, isDec bool, flags *[ragel.FlagWords]uint64, eng *payloadRulesEngine) float32 {
	trimLen := trackTrimStats(st, isDec).TrimLen
	if trimLen < 2 {
		return 0
	}
	f := &eng.flags
	if hasFastFlag(flags, f.morphStructJSONRich) {
		return 0.95
	}
	if hasFastFlag(flags, f.morphStructJSONBare) {
		return 0.65
	}
	if hasFastFlag(flags, f.morphFormKV) {
		return 0.92
	}
	if trimLen >= 4 && trimLen <= 96 && hasFastFlag(flags, f.morphSingleCleanKV) {
		return 0.88
	}
	return 0
}

func computeFastURIPathLike(st *ragel.StreamStats, flags *[ragel.FlagWords]uint64, eng *payloadRulesEngine) float32 {
	if st.RawTrim.TrimLen < 2 {
		return 0
	}
	f := &eng.flags
	if hasFastFlag(flags, f.uriSchemeStd6) && st.Spaces == 0 {
		return 0.96
	}
	if hasFastFlag(flags, f.uriPathLead) && st.Spaces == 0 && !st.HasAnyActiveByte(false, &maskAngleBrackets) {
		return 0.88
	}
	if st.Slashes >= 2 && st.Spaces == 0 && !st.HasAnyActiveByte(false, &maskURISlashInvalid) {
		return 0.72
	}
	return 0
}

func suppressFastSafeURI(st *ragel.StreamStats, dec bool, activeFlags *[ragel.FlagWords]uint64, eng *payloadRulesEngine, v2 *PVec2x) {
	f := &eng.flags
	var safeURIPunctOK bool
	if !dec {
		safeURIPunctOK = st.QuotesSingle == 0 && st.QuotesTick == 0 && st.Freq['<']+st.Freq['>']+st.Freq['|'] == 0
	} else {
		safeURIPunctOK = !st.HasAnyActiveByte(true, &maskSafeURIInvalid)
	}
	if !safeURIPunctOK {
		return
	}
	trimSt := trackTrimStats(st, dec)
	var noSpaces bool
	var slashCnt int
	var checkEmailOrTS bool
	if !dec {
		noSpaces = st.Freq[' '] == 0 || trimSt.TrimSpaces == 0
		slashCnt = st.Slashes
		checkEmailOrTS = st.Freq['@'] > 0 || st.Freq[':'] > 0 || st.Freq['-'] >= 2 || st.Slashes >= 2
	} else {
		noSpaces = st.NormBlanks == 0 || trimSt.TrimSpaces == 0
		slashCnt = st.NormSlashes
		checkEmailOrTS = true
	}
	normIsHTTP := noSpaces && hasFastFlag(activeFlags, f.uriSchemeHTTP)
	normIsCleanPath := trimSt.TrimLen >= 4 && hasFastFlag(activeFlags, f.cleanSingleSlashPath) &&
		slashCnt >= 2 && noSpaces && v2[DimPrimSensitivePath] == 0
	if (v2[DimURIPathLike] >= 0.85 || normIsHTTP || normIsCleanPath) && !hasFastFlag(activeFlags, f.trimPfxDoubleSlash) {
		v2[Dim2xSuppressSafeURI] = 0.92
	} else if checkEmailOrTS && ((trimSt.TrimLen >= 6 && trimSt.TrimLen <= 96 && hasFastFlag(activeFlags, f.morphCleanEmail)) ||
		(trimSt.TrimLen >= 19 && trimSt.TrimLen <= 35 && hasFastFlag(activeFlags, f.morphCleanTimestamp))) {
		v2[Dim2xSuppressSafeURI] = 0.95
	}
}

func (w *HTTPRegionWorkspace) observeFastASCIIMorph(
	index int,
	norm []byte,
	v *PVec2x,
	window ragel.SyntaxWindow,
	pending *pendingSpectrum,
) {
	fs := w.ensureFast()
	st := &fs.Stats
	meta := &w.views.fields[index]
	if p := int(st.Freq['%']); p > 0 {
		meta.invalidEscapes = 1 - clamp01(float64(st.URLEncBytes/3)/float64(p))
	}
	if st.HasDecoded {
		meta.layers = uint8(min(4, max(1, st.NestedLayers)))
		meta.residual = st.NormByteMask['%'>>6]&(uint64(1)<<('%'&63)) != 0
		meta.unstable = charType(st.BytesTotal, st.Digits, st.Alphas, st.Slashes, st.Spaces) !=
			charType(st.NormLen, st.NormDigits, st.NormAlphas, st.NormSlashes, st.NormSpaces)
		rawCatMask, decCatMask := fs.RawCatMask, fs.DecCatMask
		if union := bits.OnesCount32(rawCatMask | decCatMask); union > 0 {
			meta.agreement = float32(bits.OnesCount32(rawCatMask&decCatMask)) / float32(union)
		}
	}
	w.fastNormSlice = norm
	w.observeWithModeCore(index, v, st, window, pending, false, false, true)
	w.fastNormSlice = nil
}

func (w *HTTPRegionWorkspace) captureFastASCIIBehavior(index int, norm []byte, st *ragel.StreamStats, v *PVec2x) {
	if !w.context.screen || w.context.securityReport.active || w.context.telemetry.active {
		return
	}
	m, f := &w.views.fields[index], w.frame.batch.slots[index]
	raw := w.frame.batch.rawSlices[index]
	if f.loc == LocPath {
		w.captureLocationProofStats(index, f, m, st, norm)
	} else if f.loc == LocQuery || f.loc == LocBody {
		if (st.RawByteMask[0]|st.NormByteMask[0])&(1<<'='|1<<':'|1<<'*') != 0 && w.captureQuerySyntaxStats(index, f, m, st) {
			return
		}
		if mayCaptureDestination(f, m, raw, st) {
			w.captureDestinationStats(index, f, m, st, norm)
		}
	}
	w.captureObfuscationFastASCII(index, norm, st, v)
}

func (w *HTTPRegionWorkspace) captureObfuscationFastASCII(index int, norm []byte, st *ragel.StreamStats, v *PVec2x) {
	meta := &w.views.fields[index]
	f := &w.frame.batch.slots[index]
	rawSlice := w.frame.batch.rawSlices[index]
	hasNorm := st.HasDecoded && st.NormLen > 0 && len(norm) > 0 && !meta.truncated
	rawMask := &st.RawByteMask
	viewMask := rawMask
	tr := ragel.TrackRaw
	if hasNorm {
		viewMask = &st.NormByteMask
		tr = ragel.TrackDecoded
	}
	if (f.loc == LocHeader || f.loc == LocCookie) && !meta.broken && !meta.conflict && !meta.filename {
		if f.loc == LocHeader {
			if !hasNorm {
				if f.name == "user-agent" && isStrictCleanBrowserMozillaUA(rawSlice, rawMask) {
					return
				}
				if isSecCHUAHeaderName(f.name) && isStrictCleanSecCHUA(rawSlice, rawMask) {
					return
				}
				if (f.name == "accept" || f.name == "accept-language") && meta.acceptsNegotiation(f.name, rawSlice, rawMask, nil) {
					return
				}
				if (f.name == "referer" || f.name == "origin") && isStrictCleanPublicHTTPURL(rawSlice, rawMask) {
					return
				}
			} else if st.SingleLayerURL && (f.name == "referer" || f.name == "origin") &&
				rawMask[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') == 0 &&
				rawMask[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<(0x60&63)) == 0 &&
				!hasTailExecExt(rawSlice) && !(maskHas(rawMask, ';') && hasToken(rawSlice, ";.")) &&
				isStrictCleanPublicHTTPURL(norm, &st.NormByteMask) {
				return
			}
		} else if f.loc == LocCookie && len(rawSlice) >= 5 {
			if !hasNorm {
				if len(rawSlice) >= 12 && rawSlice[0] == 'e' && rawSlice[1] == 'y' && rawSlice[2] == 'J' &&
					!maskHas(rawMask, 0x60) && !(maskHas(rawMask, '[') && maskHas(rawMask, '(')) &&
					!hasTailExecExt(rawSlice) && !(maskHas(rawMask, ';') && hasToken(rawSlice, ";.")) {
					if meta.benignSerialized || isStrictClean5PartJWECookie(rawSlice, rawMask) {
						return
					}
					if len(rawSlice) <= 512 && isPureBase64Mask(rawMask) {
						trimmed := rawSlice
						for len(trimmed) > 0 && trimmed[len(trimmed)-1] == '=' {
							trimmed = trimmed[:len(trimmed)-1]
						}
						var decBuf [384]byte
						if len(trimmed) <= 512 {
							if dn, err := strictRawStdB64.Decode(decBuf[:], trimmed); err == nil && isStrictCleanFlatJSONCookie(decBuf[:dn], true) {
								return
							} else if dn, err := strictRawURLB64.Decode(decBuf[:], trimmed); err == nil && isStrictCleanFlatJSONCookie(decBuf[:dn], true) {
								return
							}
						}
					}
				}
				if (isPureCleanCookiePipeMask(rawMask) || isStrictCleanGclCookie(rawSlice, rawMask)) && !mayBeEncodedScalarMask(rawSlice, rawMask) {
					return
				}
				if isStrictCleanOpaqueTildeB64Cookie(rawSlice, rawMask) {
					if mayBeEncodedScalarMask(rawSlice, rawMask) {
						if p := encodedScalar(rawSlice); p.family != "" {
							w.recordFieldProof(index, f.loc, p.behavior(), ragel.TrackDecoded)
						}
					}
					return
				}
				if isStrictCleanCookieKVList(rawSlice, rawMask, f.name) {
					return
				}
			} else if len(norm) >= 5 && !mayBeEncodedScalarMask(rawSlice, rawMask) &&
				(plainURLLayer(rawSlice, st) || (st.SingleLayerURL && st.BytesTotal == len(rawSlice) &&
					st.BytesTotal-st.NormLen == 2*(st.URLEncBytes/3) && !maskHas(&st.NormByteMask, '%'))) {
				if isPureCleanCookiePipeMask(&st.NormByteMask) ||
					(st.SingleLayerURL && (isStrictCleanCookieKVList(norm, &st.NormByteMask, f.name) ||
						isStrictCleanFlatJSONCookie(norm, true))) {
					return
				}
			}
		}
	}
	var beh HTTPBehavior
	if (f.loc != LocHeader || f.name == "user-agent") && !meta.filename &&
		v[Dim2xSuppressSourceCode] < .50 && v[Dim2xSuppressMinifiedJS] < .50 && v[Dim2xSuppressArticleHTML] < .50 {
		immediate := maskHas(viewMask, '`') || (maskHas(viewMask, '[') && maskHas(viewMask, '('))
		if mayInspectObfuscatedParam(rawSlice, rawMask, viewMask, f, meta, immediate) {
			beh = inspectHTTPObfuscatedParameter(rawSlice, norm, hasNorm, rawMask, viewMask, f, meta, v, immediate)
		}
	}
	if beh == 0 {
		const syntax = 1<<' ' | 1<<'\t' | 1<<'<' | 1<<'>' | 1<<'(' | 1<<'=' | 1<<':' | 1<<'+' | 1<<';' | 1<<'&' | 1<<'\r' | 1<<'\n' | 1<<'*' | 1<<'%' | 1<<'$'
		if (rawMask[0]|viewMask[0])&syntax == 0 &&
			(rawMask[1]|viewMask[1])&(1<<('|'&63)|1<<(0x60&63)|1<<('{'&63)|1<<('['&63)|1<<('@'&63)) == 0 &&
			(rawMask[0]|viewMask[0])&(1<<'\''|1<<'"') == 0 &&
			(meta.container != httpJSON || !maskHas(rawMask, '\\')) &&
			!(maskHas(viewMask, '\\') && maskHas(viewMask, '{') && maskHas(viewMask, '}')) {
			opaquePlain := f.loc == LocBody && meta.container == httpOpaque && meta.plainText && !meta.markdown &&
				meta.semanticValue() && !meta.fileContent && !meta.filename && meta.invalidEscapes == 0 && isFullFieldScan(rawSlice, *f, meta, st)
			if meta.literal || !wholeHTTPArgument(rawSlice, *f, meta, st) && !opaquePlain {
				return
			}
			if mayBeEncodedScalarMask(rawSlice, rawMask) {
				beh, tr = encodedScalar(rawSlice).behavior(), ragel.TrackDecoded
			}
			if beh == 0 && st.URLEncBytes != 0 && (f.loc == LocQuery || meta.container == httpForm) {
				beh = encodedParameterProof(rawSlice, st).behavior()
			}
			if beh == 0 && len(rawSlice) >= 6 && len(rawSlice) <= 64 && (rawSlice[0] == '/' || sliceHasPrefixASCII(rawSlice, "http/")) {
				if p := hppNamedScalarMasked([]byte(f.name), rawSlice, rawMask); p.family != "" {
					beh, tr = p.behavior(), ragel.TrackRaw
				}
			}
			if beh == 0 && ((rawMask[0]|viewMask[0])&(1<<'.'|1<<':'|1<<'/'|1<<';') != 0 ||
				(rawMask[1]|viewMask[1])&(1<<('\\'&63)|1<<('~'&63)) != 0 ||
				len(rawSlice) >= 3 && len(rawSlice) <= 4) {
				pureLongDot := st.URLEncBytes == 0 && !hasNorm && len(rawSlice) > 4 &&
					(rawMask[0]|viewMask[0])&(1<<':'|1<<'/'|1<<';'|1<<'=') == 0 &&
					(rawMask[1]|viewMask[1])&(1<<('\\'&63)|1<<('~'&63)) == 0
				if p := uploadFilenameMasked(rawSlice, false, rawMask); p.family != "" {
					beh, tr = p.behavior(), ragel.TrackRaw
				} else if !pureLongDot {
					if p := fieldResourcePathProofMasked(rawSlice, f.name, rawMask); p.family != "" {
						beh, tr = p.behavior(), ragel.TrackRaw
					} else if st.URLEncBytes != 0 && len(rawSlice) <= 512 {
						var ubuf [512]byte
						var umask [4]uint64
						if dec, ok := singlePercentDecodeKeepNulMask(rawSlice, f.loc == LocQuery || meta.container == httpForm, ubuf[:0], &umask); ok {
							if p := uploadFilenameMasked(dec, false, &umask); p.family != "" {
								beh, tr = p.behavior(), ragel.TrackDecoded
							} else if p := fieldResourcePathProofMasked(dec, f.name, &umask); p.family != "" {
								beh, tr = p.behavior(), ragel.TrackDecoded
							}
						}
					} else if hasNorm {
						if p := uploadFilenameMasked(norm, false, viewMask); p.family != "" {
							beh, tr = p.behavior(), ragel.TrackDecoded
						} else if p := fieldResourcePathProofMasked(norm, f.name, viewMask); p.family != "" {
							beh, tr = p.behavior(), ragel.TrackDecoded
						}
					}
				}
			}
		} else if (f.loc == LocQuery || f.loc == LocBody) && !hasNorm &&
			len(rawSlice) >= 3 && len(rawSlice) <= 128 &&
			rawSlice[0] != ' ' && rawSlice[len(rawSlice)-1] != ' ' &&
			meta.component == httpValueOnly && !meta.filename && !meta.truncated && !meta.broken && !meta.conflict &&
			st.Spaces > 0 && st.Digits == 0 && st.Symbols == 0 && st.Slashes == 0 &&
			(rawMask[0]&^(uint64(1)<<' ')) == 0 && (rawMask[1]&^0x07fffffe07fffffe) == 0 &&
			(rawSlice[0]|32) != 'e' &&
			!(len(rawSlice) >= 6 && rawSlice[2] == ' ' && (sliceHasPrefixASCII(rawSlice, "mv ") || sliceHasPrefixASCII(rawSlice, "cp ") || sliceHasPrefixASCII(rawSlice, "dd "))) {
			return
		} else if (f.loc == LocQuery || f.loc == LocBody) &&
			meta.component == httpValueOnly && !meta.filename && !meta.truncated && !meta.broken && !meta.conflict &&
			meta.invalidEscapes == 0 &&
			(meta.container != httpJSON || !maskHas(rawMask, '\\')) &&
			(!hasNorm || (st.SingleLayerURL && st.BytesTotal-st.NormLen == 2*(st.URLEncBytes/3) && !maskHas(&st.NormByteMask, '%') &&
				(!maskHas(rawMask, '+') || (f.loc == LocQuery || meta.container == httpForm) == st.QueryPlusDecoded))) &&
			(viewMask[0]&nonCleanCookiePipeMask0) == 0 && (viewMask[1]&(nonCleanCookiePipeMask1|(1<<('|'-64))|(1<<('~'-64)))) == 0 &&
			(viewMask[2]|viewMask[3]) == 0 {
			av := rawSlice
			if hasNorm {
				av = norm
			}
			if len(av) >= 5 && len(av) <= 1024 && (av[0]|32) != 'g' && (av[0]|32) != 'y' && (av[0]|32) != 'r' && (av[0]|32) != 'b' &&
				!(maskHas(viewMask, '.') && maskLetter(viewMask, 'e') && maskLetter(viewMask, 'y') && maskLetter(viewMask, 'j')) &&
				!mayBeEncodedScalarMask(rawSlice, rawMask) && (!hasNorm || !mayBeEncodedScalarMask(av, viewMask)) {
				if av[0] == ':' || (av[0]|32) == 't' || (av[0]|32) == 'h' || (av[0]|32) == 'c' || (av[0]|32) == 'x' {
					if p := singleLineHeaderSpoofProof(av); p.family != "" {
						beh, tr = p.behavior(), ragel.TrackRaw
						if hasNorm {
							tr = ragel.TrackDecoded
						}
					}
				}
				if beh == 0 && (maskHas(viewMask, '.') || maskHas(viewMask, ':') || len(av) <= 4) {
					if hasNorm && (maskHas(rawMask, '.') || maskHas(rawMask, ':')) {
						if p := uploadFilenameMasked(rawSlice, false, rawMask); p.family != "" {
							beh, tr = p.behavior(), ragel.TrackRaw
						} else if p := fieldResourcePathProofMasked(rawSlice, f.name, rawMask); p.family != "" {
							beh, tr = p.behavior(), ragel.TrackRaw
						}
					}
					if beh == 0 {
						activeTr := ragel.TrackRaw
						if hasNorm {
							activeTr = ragel.TrackDecoded
						}
						if p := uploadFilenameMasked(av, false, viewMask); p.family != "" {
							beh, tr = p.behavior(), activeTr
						} else if p := fieldResourcePathProofMasked(av, f.name, viewMask); p.family != "" {
							beh, tr = p.behavior(), activeTr
						}
					}
				}
			} else {
				beh, tr = w.completeArgumentFastASCII(*f, meta, st, rawSlice, norm, hasNorm)
			}
		} else {
			if (meta.container != httpJSON || !maskHas(rawMask, '\\')) && maskHas(rawMask, '/') && scalarProduct(rawSlice) && !sliceHasPrefixASCII(rawSlice, "phar://") {
				if !hasNorm {
					if (rawSlice[0]|32) == 'h' && isStrictCleanPublicHTTPURL(rawSlice, rawMask) {
						return
					}
					if p := uploadFilenameMasked(rawSlice, false, rawMask); p.family != "" {
						w.recordFieldProof(index, f.loc, p.behavior(), ragel.TrackRaw)
					} else if p := resourcePathProofMasked(rawSlice, rawMask); p.family != "" {
						w.recordFieldProof(index, f.loc, p.behavior(), ragel.TrackRaw)
					}
					return
				}
				if f.loc == LocHeader && (f.name == "referer" || f.name == "origin") &&
					st.SingleLayerURL && rawMask[0]&(1<<'$') == 0 &&
					st.NormByteMask[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') == 0 &&
					st.NormByteMask[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<(0x60&63)) == 0 &&
					scalarProduct(norm) {
					if p := uploadFilenameMasked(rawSlice, false, rawMask); p.family != "" {
						w.recordFieldProof(index, f.loc, p.behavior(), ragel.TrackRaw)
					} else if p := resourcePathProofMasked(rawSlice, rawMask); p.family != "" {
						w.recordFieldProof(index, f.loc, p.behavior(), ragel.TrackRaw)
					} else if p := uploadFilenameMasked(norm, false, viewMask); p.family != "" {
						w.recordFieldProof(index, f.loc, p.behavior(), ragel.TrackDecoded)
					} else if p := resourcePathProofMasked(norm, viewMask); p.family != "" {
						w.recordFieldProof(index, f.loc, p.behavior(), ragel.TrackDecoded)
					}
					return
				}
			}
			beh, tr = w.completeArgumentFastASCII(*f, meta, st, rawSlice, norm, hasNorm)
		}
	}
	if beh == 0 {
		return
	}
	if (meta.markdown || eqFoldASCII([]byte(f.name), "markdown")) &&
		(beh == HTTPBehaviorEmbeddedSmuggling || beh == HTTPBehaviorHPP || beh == HTTPBehaviorAuthTamper) {
		return
	}
	w.recordFieldProof(index, f.loc, beh, tr)
}

func (w *HTTPRegionWorkspace) completeArgumentFastASCII(
	f httpParamRef,
	m *httpFieldMeta,
	st *ragel.StreamStats,
	raw []byte,
	norm []byte,
	hasNorm bool,
) (HTTPBehavior, ragel.TrackKind) {
	if m.component == httpPair {
		if (f.loc == LocQuery || f.loc == LocBody && m.container == httpForm) &&
			!m.broken && !m.conflict && !m.overflow && !m.truncated && !m.noTrack && !m.identifier &&
			!m.filename && !m.literal && m.invalidEscapes == 0 && completeFormPair(raw, f, m, st) {
			if pairedBrowserFragment(raw) {
				return HTTPBehaviorActiveMarkup, ragel.TrackRaw
			}
		}
		if f.loc == LocBody && !w.context.form && !m.broken && !m.overflow && !m.truncated && !m.identifier &&
			!m.filename && !m.literal && isFullFieldScan(raw, f, m, st) {
			if p := serverScriptProof(raw); p.family != "" {
				return p.behavior(), ragel.TrackRaw
			}
			if p := uploadConfigProof(raw); p.family != "" {
				return p.behavior(), ragel.TrackRaw
			}
		}
		return 0, 0
	}
	if f.loc == LocBody && m.container == httpOpaque && m.semanticValue() && !m.fileContent && !m.filename &&
		!m.literal && m.invalidEscapes == 0 && isFullFieldScan(raw, f, m, st) {
		if commandRecord(raw) {
			return HTTPBehaviorCommand, ragel.TrackRaw
		}
		if m.plainText {
			tb := trimScalar(raw)
			if len(tb) >= 6 && len(tb) <= 512 &&
				(completeLaunchBytes(tb) || (tb[0] == '-' && executionOption(tb)) || addressCommand(tb)) {
				return HTTPBehaviorCommand, ragel.TrackRaw
			}
		}
		if shiftedSQLDocument(raw, false) {
			return HTTPBehaviorSQL, ragel.TrackDecoded
		}
	}
	if f.loc == LocBody && (m.container == httpOpaque || m.container == httpMultipart && m.fileContent && !m.pagePart) &&
		m.semanticValue() && !m.filename && !m.literal && !m.benignSerialized && isFullFieldScan(raw, f, m, st) {
		if p := serverScriptProofMasked(raw, &st.RawByteMask); p.family != "" {
			return p.behavior(), ragel.TrackRaw
		}
		if p := uploadConfigMasked(raw, &st.RawByteMask); p.family != "" {
			return p.behavior(), ragel.TrackRaw
		}
		if m.container == httpOpaque {
			if m.plainText && !m.markdown {
				if p := resourcePathProof(raw); p.family != "" {
					return p.behavior(), ragel.TrackRaw
				}
			}
			if role, _ := scalarTemplate(raw); role != "" {
				return HTTPBehaviorTemplateProbe, ragel.TrackRaw
			}
			if p := objectTemplateScalarProof(raw); p.family != "" {
				return p.behavior(), ragel.TrackRaw
			}
			if !m.markdown && !m.fileContent {
				if p := embeddedHTTPProtocolOrHeaderProof(raw); p.family != "" {
					return p.behavior(), ragel.TrackRaw
				}
				if trRaw := trimScalar(raw); len(trRaw) >= 8 && trRaw[0] == '{' {
					if p := structuredArgument(trRaw); p.family != "" {
						return p.behavior(), ragel.TrackRaw
					}
				}
			}
		}
	}
	if len(raw) < 3 || !wholeScalarField(raw, f, m, st) {
		return 0, 0
	}
	if m.invalidEscapes != 0 {
		textPart := f.loc == LocBody && (m.container == httpJSON || m.container == httpMultipart)
		if textPart && !m.literal {
			if p := serverScriptProofMasked(raw, &st.RawByteMask); p.family != "" {
				return p.behavior(), ragel.TrackRaw
			}
			if p := uploadConfigMasked(raw, &st.RawByteMask); p.family != "" {
				return p.behavior(), ragel.TrackRaw
			}
			if p := uploadPartExcerptProofMasked(raw, &st.RawByteMask); p.family != "" {
				return p.behavior(), ragel.TrackRaw
			}
			if p := objectTemplateScalarProofMasked(raw, &st.RawByteMask); p.family != "" {
				return p.behavior(), ragel.TrackRaw
			}
		}
		return 0, 0
	}
	if len(raw) >= 256 && interruptedFieldMask(&st.RawByteMask) {
		if p, _, _ := fieldInterruption(raw); p.family != "" {
			return p.behavior(), ragel.TrackRaw
		}
	}
	form := f.loc == LocQuery || m.container == httpForm
	if form && hasNorm && len(norm) <= maxProofBytes && maskHas(&st.NormByteMask, '.') && !maskHas(&st.NormByteMask, '/') &&
		st.NormByteMask[0]&(1<<'<') == 0 && (st.NormByteMask[1]&(1<<('{'-64))) == 0 {
		if p := encodedParameterProof(raw, st); p.family != "" {
			return p.behavior(), ragel.TrackDecoded
		}
	}
	p, tr := scalarTrackProofFastASCII(raw, norm, hasNorm, st, form)
	if p.family == "" && m.container == httpJSON && !m.literal && !w.legacyJSONStrings {
		if st.RawByteMask[0]&(1<<'%'|1<<'$') != 0 {
			if cp := encodedCRLFTracks(raw, norm, true, &st.RawByteMask, &st.NormByteMask); cp.family != "" {
				p, tr = cp, ragel.TrackDecoded
			} else if maskHas(&st.RawByteMask, '%') {
				if hp := hppNamedScalarProof([]byte(f.name), raw); hp.family != "" {
					p, tr = hp, ragel.TrackDecoded
				}
			}
		}
	}
	if p.family == ClassCMDi && tr == ragel.TrackDecoded && !commandView(f, m, st) {
		return 0, 0
	}
	if p.family == ClassJSONParser && w.frame.batch.stats.Issues&HTTPJSONDepthLimit != 0 {
		return 0, 0
	}
	return p.behavior(), tr
}

func scalarTrackProofFastASCII(raw, norm []byte, hasNorm bool, st *ragel.StreamStats, form bool) (scalarProof, ragel.TrackKind) {
	if encodedBrowserDocument(raw, false) || shiftedBrowserDocument(raw, form) {
		return scalarProof{ClassXSS, "encoded_document"}, ragel.TrackDecoded
	}
	if shiftedSQLDocument(raw, form) {
		return scalarProof{ClassSQLi, "encoded_statement"}, ragel.TrackDecoded
	}
	if mayBeEncodedScalarMask(raw, &st.RawByteMask) && !nonTokenURLLayer(raw, st) {
		if p := encodedScalar(raw); p.family != "" {
			return p, ragel.TrackDecoded
		}
	}
	if scalarCue(raw, &st.RawByteMask) {
		if p := proveScalarMasked(raw, &st.RawByteMask); p.family != "" {
			return p, ragel.TrackRaw
		}
	}
	if !hasNorm {
		if st.RawByteMask[0]&(1<<'$'|1<<':') == (1<<'$'|1<<':') ||
			(st.RawByteMask[0]&(1<<'%') != 0 && (st.RawByteMask[0]&(1<<'0'|1<<'1') != 0 || maskLetter(&st.RawByteMask, 'c') || maskLetter(&st.RawByteMask, 'e'))) {
			if cp := encodedCRLFTracks(raw, nil, false, &st.RawByteMask, nil); cp.family != "" {
				return cp, ragel.TrackDecoded
			}
		}
		return scalarProof{}, ragel.TrackRaw
	}

	// Single-layer printable ASCII URL-decoded view (SingleLayerURL == true, NormHighBytes == 0).
	b := norm
	var proved []byte
	checkedPercent := false
	exactSingleURL := !st.URLDecodedUpper
	if scalarCue(b, &st.NormByteMask) {
		const maxExpression = 768
		if form && st.URLEncBytes != 0 && len(raw) <= 3*maxExpression && len(b) <= maxExpression &&
			maskHas(&st.NormByteMask, '.') && (maskHas(&st.NormByteMask, '(') || maskHas(&st.NormByteMask, '=')) {
			var original [3 * maxExpression]byte
			if v, ok := singlePercentDecodeUTF8(raw, true, original[:0]); ok && eqFoldASCII(v, b) {
				b = v
				checkedPercent = true
			}
		}
		if (checkedPercent || exactSingleURL) && maskHas(&st.NormByteMask, '{') && maskHas(&st.NormByteMask, '}') {
			if role, _ := scalarTemplate(b); role != "" {
				return scalarProof{ClassSSTI, role}, ragel.TrackDecoded
			}
		}
		if p := proveScalarMasked(b, &st.NormByteMask); p.family != "" {
			return p, ragel.TrackDecoded
		}
		proved = b
	} else if exactSingleURL && maskHas(&st.NormByteMask, '{') && maskHas(&st.NormByteMask, '}') {
		if role, _ := scalarTemplate(b); role != "" {
			return scalarProof{ClassSSTI, role}, ragel.TrackDecoded
		}
	}
	if exactSingleURL {
		return scalarProof{}, ragel.TrackRaw
	}

	const upperSensitiveMask0 = 1<<'\n' | 1<<'\r' | 1<<'(' | 1<<'=' | 1<<'<' | 1<<'"' | 1<<'\'' | 1<<'$' | 1<<'-' | 1<<0x1b | 1<<1 | 1<<3 | 1<<5
	const upperSensitiveMask1 = 1<<(0x60&63) | 1<<('\\'&63) | 1<<('['&63) | 1<<('{'&63)
	noCaseSensitiveCue := (st.NormLen > 4 || !st.URLDecodedUpper) &&
		!(st.NormLen >= 30 && st.NormLen <= maxProofBytes && b[0] == 'p' && b[1] == 'k' && b[2] == 3) &&
		(proved == nil ||
			st.NormByteMask[0]&upperSensitiveMask0 == 0 &&
				st.NormByteMask[1]&upperSensitiveMask1 == 0 &&
				!(st.NormTrim.FirstByte == '/' && st.NormLen <= 64) &&
				st.NormTrim.FirstByte != 'r' &&
				!(st.NormTrim.FirstByte == 'g' && st.NormLen >= 16) &&
				!(maskHas(&st.NormByteMask, '/') && maskHas(&st.NormByteMask, '.') && st.NormByteMask[0]&(1<<' '|1<<'\t') == 0) &&
				!(maskHas(&st.NormByteMask, '.') && maskLetter(&st.NormByteMask, 'e') && maskLetter(&st.NormByteMask, 'y') && maskLetter(&st.NormByteMask, 'j')))
	if !checkedPercent && !(noCaseSensitiveCue && !(maskHas(&st.NormByteMask, '{') && maskHas(&st.NormByteMask, '}'))) &&
		st.NormLen <= maxProofBytes {
		if len(raw) <= 512 {
			var smallBuf [512]byte
			var mask [4]uint64
			if dec, ok := singlePercentDecodeKeepNulMask(raw, form, smallBuf[:0], &mask); ok && len(dec) <= maxProofBytes {
				if maskHas(&mask, '{') && maskHas(&mask, '}') {
					if role, _ := scalarTemplate(dec); role != "" {
						return scalarProof{ClassSSTI, role}, ragel.TrackDecoded
					}
				}
				if !bytes.Equal(dec, proved) && scalarCue(dec, &mask) {
					if p := proveScalarCore(dec, &mask, nil, nil, nil, len(proved) == len(dec)); p.family != "" {
						return p, ragel.TrackDecoded
					}
				}
			}
		} else if p := checkLargePercentDecodedView(raw, proved, st, form); p.family != "" {
			return p, ragel.TrackDecoded
		}
	}
	return scalarProof{}, ragel.TrackRaw
}

// docCtxEOFCandidateASCII mirrors the exact pure-ASCII (0x20..0x7e) EOF filter
// predicate in embedRulesSpec.regionEOF for docCtx (numericTextCandidate ||
// sqlFragmentCandidate || templateScalarCandidate || assemblyCandidate;
// numericViewCandidate and headerTransitionCandidate are identically false on
// single-line printable ASCII).
func docCtxEOFCandidateASCII(p []byte, m *[4]uint64) bool {
	n := len(p)
	if n < 3 {
		return false
	}
	// 1. assemblyCandidate (n >= 5)
	if n >= 5 && (m[1]&(1<<(0x60&63)|1<<('^'&63)) != 0 ||
		(m[0]&(1<<'%'|1<<'!') != 0 && m[0]&(1<<'&'|1<<'(') != 0) ||
		(m[0]&(1<<'$'|1<<':') == (1<<'$'|1<<':') && m[1]&(1<<('{'&63)|1<<('}'&63)) == (1<<('{'&63)|1<<('}'&63)))) {
		return true
	}
	// 2. numericTextCandidate (n >= 6; tightened to exact pure-ASCII prerequisites of docContextTrackState.numericText)
	const comment = 1<<'/' | 1<<'*'
	separated := m[0]&(1<<' ') != 0 || m[0]&comment == comment
	if n >= 6 && separated {
		const numInitial = 1<<('A'-64) | 1<<('O'-64) | 1<<('D'-64) | 1<<('G'-64) | 1<<('X'-64)
		if m[0]&(1023<<'0') != 0 && m[1]&(numInitial|numInitial<<32) != 0 {
			v := p
			for len(v) > 0 && v[0] == ' ' {
				v = v[1:]
			}
			if (len(v) >= 8 && jsonDigit(v[0])) ||
				(n <= maxNumericView && (jsonDigit(p[0]) || (m[0]&(1<<'=') != 0 && m[0]&(1<<' ') != 0 && isASCIIAlphaByte(p[0])))) {
				return true
			}
		}
	}
	// 3. sqlFragmentCandidate (n >= 3, pure ASCII < 2048)
	if n <= maxNumericView && !((p[0] == '\'' || p[0] == '"') && sqlNameByte(p[1])) {
		const quote = 1<<'\'' | 1<<'"'
		const stop = 1<<'#' | 1<<'-'
		const sqlInitial = (1<<('A'-64) | 1<<('O'-64) | 1<<('X'-64) | 1<<('G'-64) |
			1<<('S'-64) | 1<<('L'-64) | 1<<('U'-64)) * 0x100000001
		if n >= 15 && (p[0]|32) == 's' && m[0]&(1<<' ') != 0 && m[1]&(1<<('F'-64)|1<<('f'-64)) != 0 {
			return true
		}
		if m[0]&quote != 0 && ((m[0]&(1<<' ') != 0 && m[0]&(1<<'='|1<<'<'|1<<'>') != 0) || (jsonDigit(p[0]) && m[0]&stop != 0)) {
			return true
		}
		if m[0]&quote != 0 && (m[0]&stop != 0 || m[0]&comment == comment) && (isASCIIAlphaByte(p[0]) || m[0]&(1<<';') != 0) {
			return true
		}
		if n >= 7 {
			if ((p[0]|32) == 'u' || jsonDigit(p[0])) && m[0]&comment == comment {
				return true
			}
			if n >= 10 && (jsonDigit(p[0]) || p[0] == '(') && (m[0]&(1<<';') != 0 || (m[0]&(1<<' ') != 0 && m[1]&sqlInitial != 0)) {
				return true
			}
			if separated && m[1]&sqlInitial != 0 &&
				(m[0]&quote != 0 || (jsonDigit(p[0]) && m[0]&stop != 0)) &&
				(p[0] == '\'' || p[0] == '"' || jsonDigit(p[0])) {
				return true
			}
		}
	}
	// 4. templateScalarCandidate (n >= 5)
	if n >= 5 {
		b := trimScalar(p)
		if bn := len(b); bn >= 5 {
			last := b[bn-1]
			switch b[0] {
			case '{':
				if (b[1] == '{' && b[bn-2] == '}' && last == '}') ||
					(b[1] == '%' && b[bn-2] == '%' && last == '}') {
					return true
				}
			case '$', '#', '%', '*':
				if b[1] == '{' && last == '}' {
					return true
				}
			case '@':
				if (b[1] == '{' && last == '}') || (b[1] == '(' && last == ')') {
					return true
				}
			case '<':
				if (b[1] == '%' || b[1] == '#') && last == '>' {
					return true
				}
			case '_':
				if bn >= 9 && b[1] == '_' && b[bn-2] == '_' && last == '_' {
					return true
				}
			}
		}
	}
	return false
}

func fastFirstIdentASCII(data []byte) []byte {
	n := len(data)
	i := 0
	for i < n {
		b := data[i]
		if b <= ' ' || b == 0x7f {
			i++
			continue
		}
		if (b == '`' || b == '~') && i+2 < n && data[i+1] == b && data[i+2] == b {
			i += 3
			continue
		}
		if b == '/' && i+1 < n && data[i+1] == '*' {
			i += 2
			for i+1 < n && !(data[i] == '*' && data[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
				continue
			}
			return nil
		}
		if b == '-' && i+1 < n && data[i+1] == '-' {
			i += 2
			for i < n && data[i] != '\n' && data[i] != '\r' {
				i++
			}
			continue
		}
		break
	}
	if i >= n {
		return nil
	}
	b0 := data[i]
	if !((b0|32)-'a' < 26 || b0 == '_') {
		return nil
	}
	start := i
	i++
	for i < n {
		c := data[i]
		if (c|32)-'a' < 26 || (c >= '0' && c <= '9') || c == '_' {
			i++
			continue
		}
		break
	}
	return data[start:i]
}

func fastHasGateQualifiedHead(data []byte) bool {
	id := fastFirstIdentASCII(data)
	switch len(id) {
	case 3:
		return eqFoldASCII(id, []byte("dig"))
	case 4:
		return eqFoldASCII(id, []byte("host")) || eqFoldASCII(id, []byte("ping")) ||
			eqFoldASCII(id, []byte("curl")) || eqFoldASCII(id, []byte("wget"))
	case 5:
		return eqFoldASCII(id, []byte("ping6"))
	case 8:
		return eqFoldASCII(id, []byte("nslookup"))
	default:
		return false
	}
}

func fastHasGateCmdHead(data []byte) bool {
	id := fastFirstIdentASCII(data)
	return len(id) == 3 && eqFoldASCII(id, []byte("cmd"))
}

func fastHasGateDisplayHead(data []byte) bool {
	id := fastFirstIdentASCII(data)
	switch len(id) {
	case 4:
		return eqFoldASCII(id, []byte("echo"))
	case 6:
		return eqFoldASCII(id, []byte("printf"))
	default:
		return false
	}
}
