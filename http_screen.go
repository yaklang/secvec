//go:build minirehs_regions

package secvec

import (
	"strconv"

	"github.com/yaklang/minirehs/ragel"
)

// DefaultHTTPScreenConfig increases the field count for structured bodies
// without increasing the total payload budget or the number of scored slots.
// ScreenInto honors smaller caller-specified limits too.
func DefaultHTTPScreenConfig() (HTTPMultiConfig, error) {
	cfg, err := DefaultHTTPMultiConfig()
	cfg.Limits.MaxRegions = 8192
	cfg.MaxDecodeBytes = defaultHTTPScreenDecodeBytes
	return cfg, err
}

// HTTPResolution records why an otherwise ambiguous request was passed.
// A zero value means no contextual exception was used.
type HTTPResolution uint8

const (
	HTTPResolvedProxy HTTPResolution = 1 << iota
	HTTPResolvedMetadataURL
	HTTPResolvedPreference
	HTTPResolvedTitle
	HTTPResolvedInertLink
	HTTPResolvedReportQuery
	HTTPResolvedMetadata
	HTTPResolvedTemplate
)

var (
	unsafeURLBytes   = ragel.BuildByteSetMask("<>\\\x60\"'@{}|")
	unsafeQueryBytes = ragel.BuildByteSetMask("<>\\\x60\"'@{}")
	activeSyntax     = ragel.BuildByteSetMask("<>()\\\x60$\"{};=/")
	preferenceSyntax = ragel.BuildByteSetMask("<>()\\\x60$@/|")
	unsafeLinkBytes  = ragel.BuildByteSetMask("<>\\\x60$'{}|%")
)

// Use the lane's byte sets even when URL encoding hid punctuation. Never
// infer a benign interpretation from a low model score alone.
func (s *httpValueSlot) context(f httpParamRef, meta *httpFieldMeta, sc *ragel.Scratch, e *payloadRulesEngine, base *PVec2x) {
	st := &sc.Stats
	v := &s.vector
	if meta.truncated || meta.broken || meta.conflict || v[DimValueMixed] != 0 || st.Ctrls != 0 || st.NullBytes != 0 ||
		!st.ValidUTF8 || st.HasDecoded && (!st.NormValidUTF8 || st.NormByteMask[0]&0xffffffff != 0 || st.NormByteMask[1]>>63 != 0) {
		return
	}
	mask := st.RawByteMask
	if st.HasDecoded {
		mask = st.NormByteMask
	}
	has := func(d int) bool { return v[d] >= minHTTPValueRisk }
	// Require a newly exposed quote and evidence within this exact
	// scalar. A mutation must start at a quote boundary. A comparison
	// needs the tautology and function chains plus a literal equality.
	if (f.loc == LocQuery || meta.container == httpForm) && st.BytesTotal <= 64 &&
		has(DimValueNewQuotes) && !has(DimValueDecodedURL) && !has(DimValueDecodedEnvelope) && !has(DimValueDecodedPairs) {
		if st.BytesTotal <= 48 && st.NormLen <= 32 && has(DimPrimSQLFunc) && has(DimPrimTautology) &&
			has(Dim2xSubSQLiTimeError) && mask[0]&(1<<'=') != 0 {
			s.sqlEvidence = true
		} else if has(DimPrimSQLDML) && sc.TrackHasFlag(ragel.TrackDecoded, e.flags.quotedMutation) {
			s.sqlEvidence = true
		}
	}
	if has(Dim2xSubXSSBreakout) && has(DimPrimXSSTagDOM) && has(DimPrimXSSEventProto) &&
		has(DimValueNewQuotes) && has(DimValueNewOperators) && v.decoded() && s.verified == 0 && behaviorScalar(base) {
		s.markupPair = decodedMarkupPair(sc, e, f, meta)
	}
	if s.canary || s.bare || s.redirect || s.obfuscated || s.eventAttr || s.template {
		return
	}
	// Independent hints can still be aliases of one lexical fragment.
	// An address-looking substring in a non-numeric ID isn't a network
	// target by itself. A prose title can trip both the time-function and
	// command classifiers without any grouping or executable operator.
	// Require a high value score for these collisions and otherwise review.
	id := (f.loc == LocHeader || f.loc == LocCookie) && has(Dim2xSubURLAuthorityRisk) &&
		has(DimValueURLSafe) && st.Alphas > 0 && !st.HasDecoded && st.Freq['.'] > 0
	title := f.loc == LocQuery && has(Dim2xSubCMDiUnix) && st.HasDecoded && st.NormSpaces >= 2 &&
		st.NormAlphas >= 12 && !httpValueIntersects(mask, activeSyntax) && !has(DimValueNewOperators)
	if id && singleFamily(v[:], networkID) || title && has(Dim2xSubSQLiTimeError) && singleFamily(v[:], titleHints|timeHints) {
		s.passive = true
		return
	}
	// Require a single family. Neither an unrelated clean value nor a
	// second primitive on this value can veto an alert.
	var allowed uint64
	switch {
	case has(DimPrimXSSEventProto) && (f.loc == LocCookie && has(DimValueDecodedPairs) && inertLink(f.value, sc, e.ids.xssPseudoProto) ||
		(f.loc == LocBody || f.loc == LocQuery) && exactInertLink(f, sc)):
		s.resolution = HTTPResolvedInertLink
		allowed = 1 << (DimPrimXSSEventProto - 24)
	case has(Dim2xSubOpenRedirect) && has(DimValueDecodedURL) && !isNavigationTarget(f.name) && !httpValueIntersects(mask, unsafeURLBytes) &&
		(f.loc == LocCookie || f.loc == LocHeader && f.name == "referer" || has(DimValueDecodedPairs) && !has(DimValueNewOperators)):
		s.resolution = HTTPResolvedMetadataURL
		allowed = 1<<(DimPrimSSRFNetScheme-24) | 1<<(Dim2xSubOpenRedirect-24)
	case f.loc == LocCookie && has(Dim2xSubDeserPHPPy) && st.HasDecoded && st.NormTrim.FirstByte == 'a' &&
		st.NormTrim.LastByte == '}' && mask[1]&^(1<<('a'-64)|1<<('i'-64)|1<<('{'-64)|1<<('}'-64)) == 0 && st.NormHighBytes == 0 && !httpValueIntersects(mask, preferenceSyntax):
		s.resolution = HTTPResolvedPreference
		allowed = 1<<(DimPrimDeserMagic-24) | 1<<(Dim2xSubDeserPHPPy-24)
	case title:
		s.resolution = HTTPResolvedTitle
		allowed = titleHints
	default:
		return
	}
	if !singleFamily(v[:], allowed) {
		s.resolution = 0
	} else if s.resolution == HTTPResolvedInertLink && (f.loc == LocQuery || f.loc == LocBody && meta.container == httpForm) &&
		meta.component == httpValueOnly && !meta.filename && !meta.overflow && !meta.identifier && !meta.literal &&
		!meta.noTrack && !meta.residual && meta.invalidEscapes == 0 && !isNavigationTarget(f.name) &&
		st.HasDecoded && st.BytesTotal == len(f.value) && simpleHTTPText(st) && st.URLEncBytes == int(st.Freq['%'])*3 {
		// A constant expression is only evidence for its own field. A
		// second chain, even a partial one, rules out the isolated case.
		id := e.ids.xssPseudoProto
		var only [ragel.DirtyChainWords]uint64
		only[id>>6] = 1 << (id & 63)
		s.isolatedLink = sc.TrackActiveChainWords(ragel.TrackRaw) == [ragel.DirtyChainWords]uint64{} &&
			sc.TrackActiveChainWords(ragel.TrackDecoded) == only && sc.TrackChainHits(ragel.TrackDecoded, id) == 1
	}
}

// A single fragment may activate several dimensions, or complete several
// chains at one offset. Require a second markup cue and spatial separation
// in both coordinate systems while the field still owns the decode map.
func decodedMarkupPair(sc *ragel.Scratch, e *payloadRulesEngine, f httpParamRef, m *httpFieldMeta) bool {
	if (f.loc != LocQuery && !(f.loc == LocBody && (m.container == httpJSON || m.container == httpForm))) ||
		m.component != httpValueOnly || m.identifier || m.filename || m.noTrack || m.overflow ||
		m.residual || m.invalidEscapes != 0 {
		return false
	}
	st := &sc.Stats
	const tr = ragel.TrackDecoded
	if st.BytesTotal != len(f.value) || st.NormLen <= 0 || st.NormLen > 2048 || st.HasFences ||
		st.B64Len != 0 || sc.TrackTotalFenceToggles(tr) != 0 {
		return false
	}
	n := sc.TrackUnfencedHits(tr, e.ids.xssBreakoutTag)
	if n == 0 || n == 1 && sc.TrackUnfencedHits(tr, e.ids.xssEventAttr) == 0 && sc.TrackUnfencedHits(tr, e.ids.xssPseudoProto) == 0 {
		return false
	}
	before, ok := sc.TrackChainPositions(ragel.TrackRaw)
	after, valid := sc.TrackChainPositions(tr)
	if !ok || before.Incomplete || before.Count != 0 || !valid || after.Incomplete ||
		after.Disjoint < 2 || after.FirstTo > after.LastFrom || int(after.LastTo) > st.NormLen {
		return false
	}
	// A decoder can emit several bytes for one wire interval.
	lo, hi := sc.NormRawRange(int(after.FirstFrom), int(after.FirstTo))
	a, z := sc.NormRawRange(int(after.LastFrom), int(after.LastTo))
	return lo >= 0 && lo < hi && hi <= a && a < z && z <= st.BytesTotal
}

const (
	networkID  uint64 = 1<<(DimPrimSSRFNetScheme-24) | 1<<(Dim2xSubURLAuthorityRisk-24)
	titleHints        = operandHints
	timeHints         = timerHints
)

// Only the primitive and sub-primitive coordinates are independent cues.
// 40..63 and 76..83 are representation and aggregate features.
func singleFamily(v []float32, allowed uint64) bool {
	for _, interval := range [...][2]int{{24, 40}, {64, 76}, {84, 88}} {
		for d := interval[0]; d < interval[1]; d++ {
			if v[d] >= minHTTPValueRisk && allowed&(1<<(d-24)) == 0 {
				return false
			}
		}
	}
	return true
}

// A navigation parameter can cause a redirect even when the same
// link would be incidental metadata in a different field.
func isNavigationTarget(name string) bool {
	var key [24]byte
	if len(name) > len(key) {
		return false
	}
	for i := 0; i < len(name); i++ {
		key[i] = asciiLowerLUT[name[i]]
	}
	switch string(key[:len(name)]) {
	case "next", "target", "redirect", "redirect_url", "redirect_uri", "callback", "return", "return_to", "return_url", "continue":
		return true
	}
	return false
}

// Only whole, constant expressions qualify. There is no prefix exception
// for a protocol name, an event attribute or extra script content.
func exactInertLink(f httpParamRef, sc *ragel.Scratch) bool {
	if len(f.value) > 96 || sc.Stats.B64Len != 0 {
		return false
	}
	constant := func(s string) bool {
		switch s {
		case "javascript:;", "javascript:void(0)", "javascript:void(0);", "javascript: void(0)", "javascript: void(0);":
			return true
		}
		return false
	}
	if sc.Stats.HasDecoded {
		b := sc.NormBytes()
		return len(b) <= 20 && constant(string(b))
	}
	return constant(f.value)
}

// Use the match offsets, not a substring search. Accept a single
// non-executable link in a decoded metadata pair only. A second protocol
// occurrence, even on a different track, remains unresolved.
func inertLink(raw string, sc *ragel.Scratch, proto ragel.ChainID) bool {
	if sc.TrackChainHits(ragel.TrackRaw, proto) != 0 || sc.TrackChainHits(ragel.TrackDecoded, proto) != 1 || sc.Stats.B64Len != 0 {
		return false
	}
	a, z := sc.TrackUnfencedSpan(ragel.TrackDecoded, proto)
	b := sc.NormBytes()
	if a < 1 || z <= a || int(z) > len(b) || b[a-1] != '=' || string(b[a:z]) != "javascript:" {
		return false
	}
	tail := b[z:]
	// In a quoted cookie, only the original closing delimiter can end
	// the final pair. A quote synthesized by decoding is not a boundary.
	if len(tail) > 0 && tail[len(tail)-1] == '"' && len(raw) >= 2 &&
		raw[0] == '"' && raw[len(raw)-1] == '"' && b[0] == '"' &&
		sc.Stats.Freq['"'] == 2 && simpleHTTPText(&sc.Stats) &&
		!httpValueIntersects(sc.Stats.NormByteMask, unsafeLinkBytes) &&
		(string(tail) == `void(0)"` || string(tail) == `void(0);"`) {
		start, end := sc.NormRawRange(len(b)-1, len(b))
		return start == len(raw)-1 && end == len(raw)
	}
	if len(tail) >= 7 && string(tail[:7]) == "void(0)" {
		tail = tail[7:]
	}
	if len(tail) > 0 && tail[0] == ';' {
		tail = tail[1:]
	}
	return len(tail) == 0 || tail[0] == '&'
}

// reportLiteral supplements the advisory checks. Check bounded literal
// fields while in the existing visit, never parse the JSON body a second time.
func reportLiteral(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	if f.loc != LocBody {
		return true
	}
	switch f.name {
	case "request_age_ms", "request_elapsed_ms", "http_response_code", "sample_rate", "was_proxied", "network_changed", "quic_broken":
		if !m.literal {
			return false
		}
	default:
		if m.literal {
			return false
		}
	}
	switch f.name {
	case "sample_rate":
		if len(f.value) > 16 || len(f.value) == 0 || f.value[0] < '0' || f.value[0] > '1' {
			return false
		}
		rate, err := strconv.ParseFloat(f.value, 64)
		return err == nil && rate > 0 && rate <= 1
	case "protocol":
		return f.value == "HTTPS" || f.value == "HTTP" || f.value == ""
	case "status":
		return f.value == "ok" || f.value == "http.error" || f.value == "aborted" || f.value == "http.response.invalid_chunked_encoding"
	case "quic_broken":
		return f.value == "true" || f.value == "false"
	case "url":
		if st == nil || st.Ctrls != 0 || st.NullBytes != 0 || httpValueIntersects(st.RawByteMask, unsafeURLBytes) {
			return false
		}
		if !st.HasDecoded || st.NormByteMask[0]&0xffffffff == 0 && !httpValueIntersects(st.NormByteMask, unsafeURLBytes) {
			return true
		}
		return m.querySeparator && !httpValueIntersects(st.NormByteMask, unsafeQueryBytes) &&
			(simpleHTTPText(st) || versionListText(m, st))
	}
	return true
}

// Account for both passes independently. A second encoded field,
// residual escape, nested URL or other unaccounted edit cannot borrow
// the version list's exception.
func versionListText(m *httpFieldMeta, st *ragel.StreamStats) bool {
	return m.versionEscapes != 0 && st.NestedLayers == 2 && !m.residual &&
		st.URLEncBytes == 3*int(st.Freq['%']) && st.BytesTotal-st.NormLen == 2*(st.URLEncBytes/3+int(m.versionEscapes)) &&
		st.ValidUTF8 && st.NormValidUTF8 && st.B64Len == 0 && !st.QueryPlusDecoded &&
		st.CommentHits == 0 && st.EvasionUnicodeHits == 0 && st.HTMLEntCount == 0 && st.HexUniEsc == 0 &&
		st.NormByteMask[0]&0xffffffff == 0 && st.NormByteMask[1]>>63 == 0
}

// Multiple comparisons on a large structured document produce many more
// incidental hits than a short scalar. Keep independent execution signals,
// combined traversal + file paths and hard protocol findings actionable.
// Ambiguous matches require review even when the scan budget ran out.
func (s *httpValueSlot) ambiguous() bool {
	v := &s.vector
	has := func(d int) bool { return v[d] >= minHTTPValueRisk }
	if has(DimValueMixed) || has(DimPrimWebShellCode) || has(DimPrimPromptInj) || has(DimPrimXXEEntity) ||
		has(Dim2xSubSQLiUnionStack) || has(DimPrimTautology) || has(Dim2xSubXSSDOMSink) || has(Dim2xSubCMDiWinPS) ||
		has(Dim2xSubJNDILookup) || has(Dim2xSubCRLFHeaderSplit) || has(DimValueNewControls) || s.canary || s.obfuscated || v[Dim2xSubURLAuthorityRisk] >= .9 ||
		has(DimPrimPathTraversal) && has(DimPrimSensitivePath) || has(DimPrimSQLDML) && has(DimPrimSQLFunc) {
		return false
	}
	if has(DimValueNewOperators) && (has(DimValueNewQuotes) || has(DimValueNewBrackets)) {
		return false
	}
	return has(Dim2xSubOpenRedirect) || has(DimPrimXSSEventProto) || has(DimPrimXSSTagDOM) ||
		has(DimPrimPathTraversal) || has(DimPrimSensitivePath) || has(DimPrimNoSQLLDAP) ||
		has(Dim2xSubCMDiUnix) || has(Dim2xSubURLAuthorityRisk) && !has(DimValueNewPath)
}

// A partial chain is useful for retrieval, but the first step of a time
// probe can be just an English conjunction. Do not count that one step
// as two independent SQL primitives when screening a request. Check every
// populated track before removing either coordinate.
func (w *HTTPRegionWorkspace) screenPrimitives(v *PVec2x, sc *ragel.Scratch) {
	if score := v[DimPrimSQLFunc]; score <= 0 || score >= .8 || score != v[Dim2xSubSQLiTimeError] ||
		!sc.HasFlag(w.engine.flags.sqlBoolOrSelectSpace) || sc.Stats.B64Len != 0 || !sc.Stats.ValidUTF8 || sc.Stats.NullBytes != 0 {
		return
	}
	f := &w.engine.flags
	if sc.HasFlag(f.hardSQLCore) || sc.HasFlag(f.hardSQLConfirm) || sc.HasFlag(f.doubleDash) || !singleFamily(v[:], timeHints) {
		return
	}
	id := &w.engine.ids
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !sc.Stats.HasDecoded {
			continue
		}
		if sc.TrackChainHits(tr, id.sqlTimeBlind) > 0 || sc.TrackChainHits(tr, id.sqlTimeDirect) > 0 ||
			sc.TrackChainHits(tr, id.sqlErrorSys) > 0 || sc.TrackChainHits(tr, id.sqlOrderBy) > 0 {
			return
		}
	}
	v[DimPrimSQLFunc], v[Dim2xSubSQLiTimeError] = 0, 0
}

// A context exception may inspect a directly URL-escaped scalar. The
// normalized text on its own is not sufficient: removal of a comment,
// nested escape or an inferred interpretation of '+' can change syntax.
func simpleHTTPText(st *ragel.StreamStats) bool {
	return cleanHTTPTextTracks(st) && (!st.HasDecoded || st.BytesTotal-st.NormLen == st.URLEncBytes/3*2)
}

// Complete textual tracks are a prerequisite. Each caller still has to
// account for the exact encoding transition of its own container.
func cleanHTTPTextTracks(st *ragel.StreamStats) bool {
	return st.ValidUTF8 && st.Ctrls == 0 && st.NullBytes == 0 && st.B64Len == 0 &&
		!st.QueryPlusDecoded && st.CommentHits == 0 && st.EvasionUnicodeHits == 0 && st.HTMLEntCount == 0 && st.HexUniEsc == 0 &&
		(!st.HasDecoded || st.NormLen > 0 && st.NormValidUTF8 && st.NestedLayers <= 1 &&
			st.NormByteMask[0]&0xffffffff == 0 && st.NormByteMask[1]>>63 == 0)
}

// Require the grammar to consume the same complete track that fired
// SELECT/FROM. Never apply a name's interpretation to its value.
func reportQueryField(f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, e *payloadRulesEngine, v *PVec2x) bool {
	const cues = timeHints | 1<<(DimPrimSQLDML-24) | 1<<(DimPrimTautology-24)
	st := &sc.Stats
	if m.truncated || m.broken || m.conflict || m.overflow || m.identifier ||
		!simpleHTTPText(st) || !singleFamily(v[:], cues) {
		return false
	}
	tr := ragel.TrackRaw
	n := st.BytesTotal
	if st.HasDecoded {
		tr = ragel.TrackDecoded
		n = st.NormLen
	}
	// WHERE, ORDER BY and LIMIT can each advance the last step.
	// Their count is not a statement count.
	if sc.TrackChainHits(tr, e.ids.sqlSelectFrom) == 0 || sc.HasFlag(e.flags.hardSQLCore) || sc.HasFlag(e.flags.doubleDash) {
		return false
	}
	switch sc.TrackReg(tr, e.regs.reportQuery) {
	case reportScalar:
		return !m.filename && m.component == httpValueOnly && st.BytesTotal == len(f.value)
	case reportFilename:
		return m.filename && m.container == httpMultipart
	case reportKey:
		if m.component != httpPair || (f.loc != LocQuery && m.container != httpForm) || len(f.value) == 0 || len(f.value) > 5 || st.BytesTotal != len(f.name)+1+len(f.value) {
			return false
		}
		start := n - len(f.value) - 1
		if start <= 0 {
			return false
		}
		if tr == ragel.TrackDecoded {
			b := sc.NormBytes()
			a, z := sc.NormRawRange(start, start+1)
			return a == len(f.name) && z == a+1 && b[start] == '=' && string(b[start+1:]) == f.value
		}
		return start == len(f.name)
	}
	return false
}
