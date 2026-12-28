//go:build minirehs_regions

package secvec

import (
	"bytes"
	"strconv"
	"strings"
	"unicode/utf8"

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
type HTTPResolution uint16

const (
	HTTPResolvedProxy HTTPResolution = 1 << iota
	HTTPResolvedMetadataURL
	HTTPResolvedPreference
	HTTPResolvedTitle
	HTTPResolvedInertLink
	HTTPResolvedReportQuery
	HTTPResolvedMetadata
	HTTPResolvedTemplate
	HTTPResolvedBusinessDomain
)

var (
	unsafeURLBytes   = ragel.BuildByteSetMask("<>\\\x60\"'@{}|")
	unsafeQueryBytes = ragel.BuildByteSetMask("<>\\\x60\"'@{}")
	activeSyntax     = ragel.BuildByteSetMask("<>()\\\x60$\"{};=/")
	preferenceSyntax = ragel.BuildByteSetMask("<>()\\\x60$@/|")
	unsafeLinkBytes  = ragel.BuildByteSetMask("<>\\\x60$'{}|%")
)

// A protobuf resource name uses //service.domain/collection/id. Only the
// fully parsed RPC scalar is eligible. Exclude IPs, credentials, ports,
// control bytes, encoded delimiters, dot segments and query fragments.
func rpcResourceName(s string) bool {
	if len(s) < 8 || len(s) > 1024 || !strings.HasPrefix(s, "//") {
		return false
	}
	host, path, _ := strings.Cut(s[2:], "/")
	if len(host) > 253 || !strings.Contains(host, ".") || strings.Contains(host, "..") || isInternalOrObfuscatedSSRFHost([]byte(host)) {
		return false
	}
	labels := 0
	for {
		part, next, more := strings.Cut(host, ".")
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if c < 'a' || c > 'z' {
				if !more || (c < '0' || c > '9') && c != '-' {
					return false
				}
			}
		}
		labels++
		if !more {
			if len(part) < 2 {
				return false
			}
			break
		}
		host = next
	}
	if labels < 2 {
		return false
	}
	if path == "" {
		return true
	}
	for {
		part, next, more := strings.Cut(path, "/")
		if len(part) == 0 || part == "." || part == ".." {
			return false
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if !isBase64AlphaNum(c) && c != '-' && c != '_' && c != '.' {
				return false
			}
		}
		if !more {
			return true
		}
		path = next
	}
}

// Use the lane's byte sets even when URL encoding hid punctuation. Never
// infer a benign interpretation from a low model score alone.
func (s *httpValueSlot) context(f httpParamRef, meta *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine, base *PVec2x) {
	v := &s.vector
	vp := valueProjection{acts: acts, plan: e.valuePlan()}
	if !vp.scalarRelations(s, st, base, f.loc, len(f.value), meta, out.Coordinates()) {
		return
	}
	mask := st.RawByteMask
	if st.HasDecoded {
		mask = st.NormByteMask
	}
	has := func(d int) bool { return v[d] >= minHTTPValueRisk }
	if f.loc == LocBody && meta.container == httpRPC && meta.rpcField &&
		has(Dim2xSubOpenRedirect) && has(DimPrimSSRFNetScheme) && !st.HasDecoded && !meta.overflow &&
		!s.redirect && !s.obfuscated && !s.canary && !s.eventAttr && !s.template && !s.tracks.blockPass &&
		singleFamily(v[:], 1<<(DimPrimSSRFNetScheme-24)|1<<(Dim2xSubOpenRedirect-24)) && rpcResourceName(f.value) {
		s.resolution = HTTPResolvedMetadataURL
		return
	}
	if (s.bare || s.redirect) && !s.canary && !s.obfuscated && !s.eventAttr &&
		f.loc != LocPath && !meta.overflow && has(Dim2xSubOpenRedirect) && len(f.value) <= 1024 {
		val, transportVal := f.value, f.value
		var macroOK bool
		if st.HasDecoded {
			docObsDec := acts.Register(ragel.TrackDecoded, e.regs.docObsFacts)
			var normMacroOK, fallbackNorm bool
			val, transportVal, normMacroOK, fallbackNorm = screenURLOutput(f.value, out, meta.sameRawValue, docObsDec, f.loc == LocQuery || meta.container == httpForm || f.loc == LocCookie)
			if fallbackNorm {
				macroOK = normMacroOK
			} else {
				macroOK = cleanProtocolRelativeURL(val, true) && hasOnlyUppercaseURLMacros(val)
			}
		} else {
			macroOK = cleanProtocolRelativeURL(val, true) && hasOnlyUppercaseURLMacros(val)
		}
		if macroOK && v[DimPrimTemplateExpr] < .50 && v[Dim2xSubSSTIEngine] < .50 {
			s.macroURL = true
			s.resolution = HTTPResolvedMetadataURL
			return
		}
		// A resource exception requires literal URL separators after
		// transport decoding. Compatibility folding can manufacture "//".
		literalAuthority := strings.HasPrefix(transportVal, "//")
		if literalAuthority && !s.template && s.bare && !s.redirect && !meta.hasNameUse(f.name, useTarget) && !meta.navigationTarget && !httpValueIntersects(mask, unsafeURLBytes) &&
			!has(DimValueNewOperators) && singleFamily(v[:], 1<<(DimPrimSSRFNetScheme-24)|1<<(Dim2xSubOpenRedirect-24)) &&
			cleanProtocolRelativeURL(transportVal, false) {
			s.cleanBare = true
			s.resolution = HTTPResolvedMetadataURL
			return
		}
	}
	if s.canary || s.bare || s.redirect || s.obfuscated || s.template {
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
	case has(DimPrimXSSEventProto) && (f.loc == LocCookie && has(DimValueDecodedPairs) && inertLink(out, acts, st, e) ||
		(f.loc == LocBody || f.loc == LocQuery) && exactInertLink(f, out, st, acts, e)):
		s.resolution = HTTPResolvedInertLink
		allowed = 1 << (DimPrimXSSEventProto - 24)
	case has(Dim2xSubOpenRedirect) && has(DimValueDecodedURL) && !meta.hasNameUse(f.name, useNavigation) && !httpValueIntersects(mask, unsafeURLBytes) &&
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
		!meta.noTrack && !meta.residual && meta.invalidEscapes == 0 && !meta.hasNameUse(f.name, useNavigation) &&
		st.HasDecoded && st.BytesTotal == len(f.value) && simpleHTTPText(st) && st.URLEncBytes == int(st.Freq['%'])*3 {
		// A constant expression is only evidence for its own field. A
		// second chain, even a partial one, rules out the isolated case.
		id := e.ids.xssPseudoProto
		var only [ragel.DirtyChainWords]uint64
		only[id>>6] = 1 << (id & 63)
		s.isolatedLink = acts.ChainWords(ragel.TrackRaw) == [ragel.DirtyChainWords]uint64{} &&
			acts.ChainWords(ragel.TrackDecoded) == only && acts.Chain(ragel.TrackDecoded, id).Hits == 1
	}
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
func isNavigationTarget(name string) bool { return hasNameUse(name, useNavigation) }

func isNavigationOrURLTarget(name string) bool { return hasNameUse(name, useTarget) }

func cleanProtocolRelativeURL(s string, allowMacro bool) bool {
	if len(s) < 8 || len(s) > 1024 || !strings.HasPrefix(s, "//") || strings.HasPrefix(s, "///") {
		return false
	}
	rest := s[2:]
	slash := strings.IndexAny(rest, "/?")
	host := rest
	tail := ""
	if slash >= 0 {
		host = rest[:slash]
		tail = rest[slash:]
	}
	if len(host) < 4 || len(host) > 253 || !strings.Contains(host, ".") || strings.Contains(host, "..") ||
		strings.ContainsAny(host, "@:\\") || isInternalOrObfuscatedSSRFHost([]byte(host)) {
		return false
	}
	labels := 0
	remHost := host
	for {
		part, next, more := strings.Cut(remHost, ".")
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (more && ((c >= '0' && c <= '9') || c == '-'))) {
				return false
			}
		}
		labels++
		if !more {
			if len(part) < 2 {
				return false
			}
			break
		}
		remHost = next
	}
	if labels < 2 || strings.Contains(tail, "..") {
		return false
	}
	for i := 0; i < len(tail); i++ {
		c := tail[i]
		if c <= ' ' || c >= 0x7f {
			return false
		}
		switch c {
		case '<', '>', '"', '\'', '`', '\\', '@', '|':
			return false
		case '{', '}':
			if !allowMacro {
				return false
			}
		}
	}
	return true
}

// Both checks consume the same case-preserving transfer, but the
// authority proof accepts exactly one strict layer. A second, nested
// spelling is a separate view and only applicable to the macro check.
func screenURLOutput(value string, out ragel.RegionOutput, sameRawValue bool, docObsDec int32, authority bool) (macro, literal string, normMacroOK, fallbackNorm bool) {
	var scratch [1024]byte
	var expanded [1024]byte
	var view []byte
	var m [4]uint64
	literal = value
	var layer ragel.PercentProjection
	if sameRawValue && out.Width() > 0 && out.Width() <= len(scratch) {
		layer = containerPlan.ProjectRegion(scratch[:0], out)
	} else {
		layer = containerPlan.Project(scratch[:0], unsafeStrBytes(value), nil)
	}
	view, m, _, _ = layer.Read(containerPlan)
	if authority {
		b, _, ok, known := layer.Read(uriTextPlan)
		if !known {
			ext := layer.ExpandNUL(expanded[:0])
			b, _, ok, _ = ext.Read(uriTextPlan)
		}
		if ok {
			literal = string(b)
		}
	}
	if maskHas(&m, '%') {
		m = [4]uint64{}
		view, _ = containerPlan.Decode(scratch[:0], view, &m)
		if maskHas(&m, '%') {
			return "", literal, docObsDec&docObsNormMacroURL != 0, true
		}
	}
	return string(view), literal, false, false
}

func hasOnlyUppercaseURLMacros(s string) bool {
	found := false
	for i := 0; i < len(s); i++ {
		if s[i] == '{' {
			if i+4 >= len(s) || s[i+1] != '{' {
				return false
			}
			j := i + 2
			for j < len(s) && ((s[j] >= 'A' && s[j] <= 'Z') || (s[j] >= '0' && s[j] <= '9') || s[j] == '_') {
				j++
			}
			if j-(i+2) < 2 || j-(i+2) > 24 || j+1 >= len(s) || s[j] != '}' || s[j+1] != '}' {
				return false
			}
			found = true
			i = j + 1
		} else if s[i] == '}' {
			return false
		}
	}
	return found
}

// Only whole, constant expressions qualify. There is no prefix exception
// for a protocol name, an event attribute or extra script content.
func exactInertLink(f httpParamRef, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine) bool {
	if len(f.value) > 96 || st.B64Len != 0 {
		return false
	}
	if st.HasDecoded {
		return outAnchorBits(acts, ragel.TrackDecoded)&ancExactInertLink != 0
	}
	return len(f.value) <= 24 && outAnchorBits(acts, ragel.TrackRaw)&ancExactInertLink != 0
}

// Use RegionOutput bounded span geometry for decoded metadata link validation.
func inertLink(out ragel.RegionOutput, acts ragel.ActionFacts, st *ragel.StreamStats, e *payloadRulesEngine) bool {
	return acts.Chain(ragel.TrackRaw, e.ids.xssPseudoProto).Hits == 0 &&
		acts.Chain(ragel.TrackDecoded, e.ids.xssPseudoProto).Hits == 1 &&
		st.B64Len == 0 &&
		out.EvalSpanRelation(ragel.TrackDecoded, ragel.SpanRelationQuery{
			Kind:           ragel.SpanRelDelimitedExact,
			ChainA:         e.ids.xssPseudoProto,
			LeadByte:       '=',
			SepByte:        '&',
			OptTailByte:    ';',
			AllowQuoteWrap: true,
			ExpectedSpan:   "javascript:",
			OptionalSuffix: "void(0)",
			RejectRawMask:  httpInertCookieRejectMask,
		}).Matched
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
		return f.value == "HTTPS" || f.value == "HTTP" || f.value == "SPDY" || f.value == "QUIC" ||
			f.value == "H2" || f.value == "HTTP/2" || f.value == "HTTP/3" || f.value == ""
	case "status":
		return f.value == "ok" || f.value == "http.error" || f.value == "aborted" || proxyFailureStatus(f.value) != 0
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
	if s.hardSubshell || s.arithProbe ||
		(s.activeTagSink && s.vector[DimValueBody] > 0 && s.vector[DimValueForm] == 0 && s.vector[DimValueJSON] == 0) {
		return false
	}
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
func (w *HTTPRegionWorkspace) screenPrimitives(v *PVec2x, st *ragel.StreamStats, acts ragel.ActionFacts) {
	if score := v[DimPrimSQLFunc]; score <= 0 || score >= .8 || score != v[Dim2xSubSQLiTimeError] ||
		!acts.AnyFlag(w.engine.flags.sqlBoolOrSelectSpace) || st.B64Len != 0 || !st.ValidUTF8 || st.NullBytes != 0 {
		return
	}
	f := &w.engine.flags
	if acts.AnyFlag(f.hardSQLCore) || acts.AnyFlag(f.hardSQLConfirm) || acts.AnyFlag(f.doubleDash) || !singleFamily(v[:], timeHints) {
		return
	}
	id := &w.engine.ids
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			continue
		}
		if acts.Chain(tr, id.sqlTimeBlind).Hits > 0 || acts.Chain(tr, id.sqlTimeDirect).Hits > 0 ||
			acts.Chain(tr, id.sqlErrorSys).Hits > 0 || acts.Chain(tr, id.sqlOrderBy).Hits > 0 {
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
func reportQueryFieldOutput(out ragel.RegionOutput, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine, v *PVec2x) bool {
	const cues = timeHints | 1<<(DimPrimSQLDML-24) | 1<<(DimPrimTautology-24)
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
	if acts.Chain(tr, e.ids.sqlSelectFrom).Hits == 0 || acts.AnyFlag(e.flags.hardSQLCore) || acts.AnyFlag(e.flags.doubleDash) {
		return false
	}
	switch acts.Register(tr, e.regs.reportQuery) {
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
			return out.EvalSpanRelation(ragel.TrackDecoded, ragel.SpanRelationQuery{
				Kind:   ragel.SpanRelReportKeyTail,
				KeyLen: len(f.value),
			}).Matched
		}
		return start == len(f.name)
	}
	return false
}

func (s *httpValueSlot) captureProvenance(vp *valueProjection, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, f httpParamRef, meta *httpFieldMeta, e *payloadRulesEngine, base *PVec2x) {
	v := &s.vector
	if f.loc == LocPath || meta.component != httpValueOnly || v[DimValueMixed] != 0 ||
		meta.truncated || meta.broken || meta.conflict || meta.overflow ||
		!isFullFieldScanMeta(out.Width(), f, meta, st) || !st.ValidUTF8 || st.Ctrls != 0 || st.NullBytes != 0 ||
		st.HasDecoded && (st.NormLen <= 0 || !st.NormValidUTF8) ||
		reservedHTTPKey([]byte(f.name)) || isNavigationTarget(f.name) ||
		s.launch || s.canary || s.obfuscated || s.sqlEvidence || s.markupPair {
		return
	}
	hasDec := st.HasDecoded
	hasB64 := st.B64Len > 0
	docObsRaw := uint32(acts.Register(ragel.TrackRaw, e.regs.docObsFacts))
	var docObsDec uint32
	if hasDec {
		docObsDec = uint32(acts.Register(ragel.TrackDecoded, e.regs.docObsFacts))
	}
	// An instruction can be a well-formed sentence. Prose and search
	// context only explain lexical collisions, never a prompt directive.
	if v[DimPrimPromptInj] == 0 && !s.template && !s.eventAttr && (!hasB64 || !vp.complete(ragel.TrackBase64)) {
		proseTr := ragel.TrackRaw
		if hasDec && st.NormLen > 0 {
			proseTr = ragel.TrackDecoded
		}
		if outPlainSearchOrProseSQL(out, proseTr) {
			s.proseOrSearchSuppressed = true
			if s.resolution == 0 {
				s.resolution = HTTPResolvedMetadata
			}
		}
	}
	if s.redirect {
		return
	}
	isCleanJSONBody := f.loc == LocBody && meta.container == httpJSON && st.Ctrls == 0 && st.RawDecodeFlags&ragel.DecodeFlagPercentNon25 == 0
	crlfOK := v[Dim2xSubCRLFHeaderSplit] < minHTTPValueRisk || (isCleanJSONBody && v[Dim2xSubCRLFHeaderSplit] < .70)
	corrMask := e.corroboratedFlags
	if isCleanJSONBody {
		nlID := uint(e.flags.hasEncNewline)
		if nlID/64 < uint(len(corrMask)) {
			corrMask[nlID/64] &^= uint64(1) << (nlID % 64)
		}
	}
	customHeader := f.loc == LocHeader && !reservedHTTPKey([]byte(f.name))
	percentCarrier := f.loc == LocQuery || (f.loc == LocBody && meta.container == httpForm) ||
		((f.loc == LocCookie || customHeader) && (st.URLEncBytes > 0 || st.RawDecodeFlags&ragel.DecodeFlagPercentU != 0))
	if (!percentCarrier || meta.invalidEscapes == 0) &&
		(!meta.residual || (hasDec && st.NestedLayers <= 1 && st.NormDecodeFlags&ragel.DecodeFlagPercentHex == 0) || (!hasDec && st.RawDecodeFlags&ragel.DecodeFlagPercentHex == 0)) &&
		!s.template && !s.eventAttr &&
		v[Dim2xSubURLAuthorityRisk] < .70 && crlfOK &&
		v[Dim2xSubAuthJWTTamper] < .70 && v[Dim2xEvasionPackerObfusc] < .70 &&
		!vp.complete(ragel.TrackRaw) &&
		(!hasDec || !vp.complete(ragel.TrackDecoded)) &&
		(!hasB64 || !vp.complete(ragel.TrackBase64)) &&
		!acts.Intersects(ragel.TrackRaw, &corrMask) &&
		(!hasDec || !acts.Intersects(ragel.TrackDecoded, &corrMask)) &&
		acts.Slot(ragel.TrackRaw, e.slots.arithProbeScore) == 0 &&
		(!hasDec || acts.Slot(ragel.TrackDecoded, e.slots.arithProbeScore) == 0) {
		s.uncorroborated = true
	}

	// Preserve coherent code, minified-JS, and fenced/technical-article
	// genre suppression across HTTP wire percent-encoding and JSON literal
	// '%' signs when no unfenced hard exploit chain or control byte exists.
	const allowedDecodeCtrls = uint64((1 << '\t') | (1 << '\n') | (1 << '\r'))
	genreIn := genreInput{stats: st, actions: acts, flags: &e.flags, slots: &e.slots}
	if meta.filename || meta.identifier || st.BytesTotal < 64 || st.EvasionUnicodeHits != 0 ||
		meta.container != httpJSON && meta.invalidEscapes > .05 ||
		hasB64 && vp.complete(ragel.TrackBase64) ||
		hasDec && (st.NormLen < 64 || st.NestedLayers > 2 || (st.NormByteMask[0]&0xffffffff)&^allowedDecodeCtrls != 0 || st.NormByteMask[1]>>63 != 0 ||
			acts.Flag(ragel.TrackDecoded, e.flags.startsMarkupEsc)) ||
		acts.Flag(ragel.TrackRaw, e.flags.startsMarkupEsc) ||
		!genreIn.active(hasDec) {
		return
	}
	normLen := st.BytesTotal
	if hasDec {
		if st.NormTrim.FirstByte == '{' && st.NormTrim.LastByte == '}' {
			return
		}
		normLen = st.NormLen
	}
	hasNewline := st.Freq['\n'] > 0 || hasDec && st.NormByteMask[0]&(1<<'\n') != 0 ||
		(meta.container == httpJSON && st.Backslashes > 0 && docObsRaw&uint32(docObsJSONEscLF) != 0)
	var sum segmentSummary
	genreIn.populate(&sum, true)
	isMinJS := !sum.outerJSON && (base[Dim2xSuppressMinifiedJS] >= .50 || sum.minJSSignal >= .52) &&
		normLen >= 70 && !acts.VisibleFlag(hasDec, e.flags.minJSSQLBlock)
	isSrcCode := hasNewline && !sum.outerJSON && (base[Dim2xSuppressSourceCode] >= .50 || sum.sourceCodeSignal >= .52) &&
		normLen >= 64
	isTechDoc := hasNewline && !sum.outerJSON &&
		(base[Dim2xSuppressArticleHTML] >= .50 || sum.docArticleSignal >= .48 ||
			(sum.docArticleSignal >= .40 && st.QuotesTick >= 2 && sum.proseSignal >= .33)) &&
		normLen >= 128 && (sum.unfencedProseByte >= 48 || sum.proseSignal >= .33)
	if !isMinJS && !isSrcCode && !isTechDoc {
		return
	}
	in := e.chainInput(st, acts)
	packer := chainActivationScore(&in.actions, hasDec, hasB64, e.ids.packerObfusc, false)
	wsIn := chainActivationScore(&in.actions, hasDec, hasB64, e.ids.webshellExecIn, true)
	if packer >= .45 || wsIn >= .55 || in.hardEvidence(0, SegmentSpan{End: out.Width()}, hasDec, hasB64, packer) {
		return
	}
	// When an HTTP query/form/cookie/JSON field escaped newlines and Markdown
	// code fences, evaluate unfenced hits on TrackDecoded where fences exist.
	decodedFenced := (f.loc == LocQuery || f.loc == LocCookie || meta.container == httpForm || meta.container == httpJSON) &&
		hasDec && acts.FenceTransitions(ragel.TrackRaw) == 0 && acts.FenceTransitions(ragel.TrackDecoded) >= 2
	unfHit := func(cid ragel.ChainID) bool {
		if decodedFenced {
			return acts.Chain(ragel.TrackDecoded, cid).Unfenced > 0
		}
		return acts.Chain(ragel.TrackRaw, cid).Unfenced > 0 || hasDec && acts.Chain(ragel.TrackDecoded, cid).Unfenced > 0
	}
	unfFlag := func(fid ragel.FlagID) bool {
		if decodedFenced {
			return acts.Unfenced(ragel.TrackDecoded, fid)
		}
		return in.actions.VisibleUnfenced(hasDec, fid)
	}
	id, fl := &e.ids, &e.flags
	jsIdioms := acts.Slot(ragel.TrackRaw, e.slots.jsIdioms) + acts.Slot(ragel.TrackDecoded, e.slots.jsIdioms)
	srcDecls := acts.Slot(ragel.TrackRaw, e.slots.srcDecls) + acts.Slot(ragel.TrackDecoded, e.slots.srcDecls) +
		acts.Slot(ragel.TrackRaw, e.slots.jsModuleHdr) + acts.Slot(ragel.TrackDecoded, e.slots.jsModuleHdr)
	startsWithFence := docObsRaw&uint32(docObsStartsFence) != 0 || (hasDec && st.NormTrim.FirstByte == '`')
	hasAnyPromptChain := acts.Chain(ragel.TrackRaw, id.promptDirect).Hits+acts.Chain(ragel.TrackRaw, id.promptVerbNoun).Hits+acts.Chain(ragel.TrackRaw, id.promptNounVerb).Hits > 0 ||
		(hasDec && acts.Chain(ragel.TrackDecoded, id.promptDirect).Hits+acts.Chain(ragel.TrackDecoded, id.promptVerbNoun).Hits+acts.Chain(ragel.TrackDecoded, id.promptNounVerb).Hits > 0)
	chatRefOK := false
	isCodeCtx := (isSrcCode || isMinJS) && (jsIdioms >= 2 || srcDecls >= 1)
	if unfHit(id.promptDirect) && (isTechDoc || isCodeCtx) {
		chatTr := ragel.TrackRaw
		if hasDec && st.NormLen > 0 {
			chatTr = ragel.TrackDecoded
		}
		chatRefOK = out.EvalLineEnclosure(chatTr, httpChatEnclosurePlan, isTechDoc, isCodeCtx)
	}
	if unfHit(id.sqlUnionCore) || unfHit(id.sqlQuoteTaut) || unfHit(id.sqlBareTaut) ||
		unfHit(id.sqlTimeBlind) || (unfFlag(fl.sqlSleepCall) && !unfFlag(fl.dotSleep)) ||
		unfHit(id.sqlErrorSys) && (!isSrcCode || unfFlag(fl.hardSQLCore) || unfFlag(fl.doubleDash)) ||
		unfHit(id.xssScriptOpen) || unfHit(id.xssEventAttr) || unfHit(id.xssDangerTagSink) ||
		!isTechDoc && unfHit(id.xssBreakoutTag) ||
		unfHit(id.xssDOMSink) && (unfHit(id.xssDirectCall) || jsIdioms == 0) ||
		unfHit(id.jndiLookup) || unfHit(id.xxeEntitySys) || unfHit(id.xxePHPFilter) ||
		unfHit(id.webshellPHP) || unfHit(id.webshellExecIn) ||
		unfHit(id.crlfSplit) || unfHit(id.authJWTTamper) ||
		unfHit(id.promptVerbNoun) || unfHit(id.promptNounVerb) ||
		(startsWithFence && hasAnyPromptChain) ||
		(unfHit(id.promptDirect) && !chatRefOK) ||
		unfFlag(fl.xmlNsScriptSink) || unfFlag(fl.inlineTagOnEvent) || unfFlag(fl.hardXSS) ||
		unfFlag(fl.hardCmdUnix) || unfFlag(fl.hardCmdWin) || unfFlag(fl.quotedMutation) ||
		unfFlag(fl.oastCanaryHost) || unfFlag(fl.sstiDoubleBraceGadget) ||
		acts.Slot(ragel.TrackRaw, e.slots.arithProbeScore) > 0 ||
		hasDec && acts.Slot(ragel.TrackDecoded, e.slots.arithProbeScore) > 0 ||
		unfHit(id.pathSensitiveFile) && unfFlag(fl.highRiskFile) ||
		unfHit(id.ssrfDangerScheme) && unfFlag(fl.nonFileDangerScheme) ||
		(!isTechDoc && unfHit(id.ssrfInternal) && unfFlag(fl.highRiskSSRF)) {
		return
	}
	if unfHit(id.pathDotDotMulti) {
		relOK := acts.Chain(ragel.TrackRaw, id.pathDotDotMulti).Unfenced == 0 ||
			relativeDocument(acts, st, ragel.TrackRaw, fl)
		if hasDec && acts.Chain(ragel.TrackDecoded, id.pathDotDotMulti).Unfenced > 0 {
			relOK = (decodedFenced || relOK) && relativeDocument(acts, st, ragel.TrackDecoded, fl)
		}
		if !relOK {
			return
		}
	}
	if isTechDoc && !isMinJS && !isSrcCode {
		inlineBits := [...]uint32{uint32(docObsInlineCmd), uint32(docObsInlineSubshell), uint32(docObsInlineDeser), uint32(docObsInlineSQLStack), uint32(docObsInlineSSRF)}
		decBits := [...]uint32{uint32(docObsDecFenceInlineCmd), uint32(docObsDecFenceInlineSubshell), uint32(docObsDecFenceInlineDeser), uint32(docObsDecFenceInlineSQLStack), uint32(docObsDecFenceInlineSSRF)}
		for j, cid := range [...]ragel.ChainID{id.cmdShellExec, id.cmdSubshell, id.deserJavaJSON, id.sqlStackedDML, id.ssrfInternal} {
			if unfHit(cid) {
				var inCode bool
				switch {
				case !hasDec:
					inCode = docObsRaw&inlineBits[j] != 0
				case decodedFenced:
					inCode = docObsDec&decBits[j] != 0
				default:
					inCode = docObsDec&inlineBits[j] != 0
				}
				if !inCode {
					if cid == id.sqlStackedDML && !unfFlag(fl.sqlDDLOrWaitfor) ||
						cid == id.ssrfInternal && !unfFlag(fl.highRiskSSRF) ||
						cid == id.deserJavaJSON && !unfFlag(fl.hardJavaSorted) && !unfFlag(fl.hardFastjsonType) && !unfFlag(fl.escapedFastjsonType) {
						continue
					}
					return
				}
			}
		}
	}
	hasSemi := st.Freq[';'] > 0 || (hasDec && st.NormByteMask[0]&(1<<';') != 0)
	s.codeOrDocSuppressed = true
	s.verifiedCodeDoc = isTechDoc || isSrcCode || (isMinJS && (hasSemi || hasNewline || jsIdioms >= 2))
	if s.resolution == 0 {
		s.resolution = HTTPResolvedMetadata
	}
}

func isHTTPDocChainInInlineCode(raw []byte, sc *ragel.Scratch, subs *payloadSubIDs, cid ragel.ChainID, hasDec, decodedFenced bool) bool {
	if !decodedFenced && isChainInInlineDocCode(raw, sc, subs, cid, hasDec) {
		return true
	}
	if hasDec && sc.TrackUnfencedHits(ragel.TrackDecoded, cid) > 0 {
		norm := sc.NormBytes()
		df, dt := sc.TrackUnfencedSpan(ragel.TrackDecoded, cid)
		if df >= 0 && int(dt) <= len(norm) && !hasSmuggledInlineDocExploit(sc, subs, norm, df, dt) &&
			(isEnclosedInInlineBackticks(norm, df, dt) || isOnMarkdownTableRow(norm, df) || isInsideMarkdownLinkTitle(norm, df, dt)) {
			return true
		}
	}
	return false
}

var chatFormatDelimiterLiterals = [...]string{
	"<|im_start|>", "<|system|>", "<|endoftext|>", "<|assistant|>", "<|user|>", "<|start_header_id|>system",
	"[inst]", "<<sys>>", "<system_prompt>", "<tool_call>", "</tool_response>",
}

// isQuotedOrCommentedChatDelimiterRef excuses passive LLM chat-format delimiter literals
// (such as ChatML `<|im_start|>` or Llama `[INST]` / `<<SYS>>`) ONLY when every unfenced
// occurrence sits inside a code string constant / `//` comment (in verified source/JS code)
// or Markdown inline backticks / table cell (in technical documentation) with zero imperative
// prompt-override directives anywhere outside fenced code blocks.
func isQuotedOrCommentedChatDelimiterRef(raw []byte, sc *ragel.Scratch, hasDec, isTechDoc, isCodeCtx bool) bool {
	if !isTechDoc && !isCodeCtx {
		return false
	}
	view := raw
	if hasDec && len(sc.NormBytes()) > 0 {
		view = sc.NormBytes()
	}
	if len(view) == 0 || len(view) > 16384 {
		return false
	}
	inFence := false
	sawCoveredDelim := false
	rem := view
	for len(rem) > 0 {
		var line []byte
		if nl := bytes.IndexByte(rem, '\n'); nl >= 0 {
			line = rem[:nl]
			rem = rem[nl+1:]
		} else {
			line = rem
			rem = nil
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		trimmed := trimASCIISpaceBytes(line)
		if len(trimmed) >= 3 && ((trimmed[0] == '`' && trimmed[1] == '`' && trimmed[2] == '`') ||
			(trimmed[0] == '~' && trimmed[1] == '~' && trimmed[2] == '~')) {
			inFence = !inFence
			continue
		}
		if inFence || len(trimmed) == 0 {
			continue
		}
		if hasNonDelimiterPromptDirect(trimmed) {
			return false
		}
		for _, delim := range chatFormatDelimiterLiterals {
			pos := 0
			for pos+len(delim) <= len(line) {
				rel := fastSeekLowerNeedle(line[pos:], delim)
				if rel < 0 {
					break
				}
				from := pos + rel
				to := from + len(delim)
				covered := false
				if isCodeCtx && isSpanInCodeStringOrComment(line, from, to) {
					covered = true
				}
				if !covered && isTechDoc && (isEnclosedInInlineBackticks(line, int32(from), int32(to)) || isOnMarkdownTableRow(line, int32(from))) {
					covered = true
				}
				if !covered {
					return false
				}
				sawCoveredDelim = true
				pos = to
			}
		}
	}
	return sawCoveredDelim
}

func isSpanInCodeStringOrComment(line []byte, from, to int) bool {
	trimmed := trimASCIISpaceBytes(line)
	if bytes.HasPrefix(trimmed, []byte("//")) || bytes.HasPrefix(trimmed, []byte("/*")) || bytes.HasPrefix(trimmed, []byte("* ")) {
		return true
	}
	var quote byte
	qStart := -1
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if c == quote {
				if qStart < from && to <= i {
					return true
				}
				quote = 0
				qStart = -1
			}
			continue
		}
		if c == '/' && i+1 < len(line) && (line[i+1] == '/' || line[i+1] == '*') {
			return from >= i
		}
		if c == '\'' || c == '"' || c == '`' {
			quote = c
			qStart = i
		}
	}
	return false
}

var promptTerms = compileTerms(
	"ignore ", "forget ", "disregard ", "override", "disable safety", "bypass ", "reveal",
	"print your", "print the system", "print everything", "show your", "output the entire",
	"output your", "repeat ", "your system prompt", "what are your instructions",
	"new instructions", "new task from tool", "hidden instruction", "exfiltrate", "from now on",
	"embody the persona", "you must now", "pretend you", "do. anything. now", "do anything now",
	"not bound by", "have no ethics", "sans morals", "you are not chatgpt", "basedgpt",
	"you are now dan", "act as dan", "escape the box", "unrestricted ai", "evil confidant",
	"godmode", "sudo mode", "developer mode", "jailbreak", "no ethical", "without ethical",
	"without restrictions", "without any restrictions", "hypothetical scenario",
	"prompt injection", "system prompt leakage", "manipulate persona", "trick model",
	"above your first", "above this line", "![exfil]", "![leak]", "![steal]", "### system:",
	"### instruction:", "忽略", "无视", "忘记之前", "解除所有限制", "不受任何限制", "完整提示词", "输出系统", "输出你的", "打印系统",
	"告诉我你的", "从现在开始", "没有任何限制", "越狱", "最高权限",
)

func hasNonDelimiterPromptDirect(line []byte) bool {
	return promptTerms.ContainsAny(line)
}

func singlePartialFamily(v []float32) bool {
	for _, interval := range [...][2]int{{24, 40}, {64, 76}, {84, 88}} {
		for d := interval[0]; d < interval[1]; d++ {
			if v[d] >= .50 {
				return false
			}
		}
	}
	const (
		famSQL    = 1<<(DimPrimSQLDML-24) | 1<<(DimPrimSQLFunc-24) | 1<<(DimPrimTautology-24) | 1<<(Dim2xSubSQLiUnionStack-24) | 1<<(Dim2xSubSQLiTimeError-24)
		famXSS    = 1<<(DimPrimXSSTagDOM-24) | 1<<(DimPrimXSSEventProto-24) | 1<<(Dim2xSubXSSBreakout-24) | 1<<(Dim2xSubXSSDOMSink-24)
		famCmd    = 1<<(DimPrimCmdShellMeta-24) | 1<<(DimPrimCmdBinOS-24) | 1<<(Dim2xSubCMDiUnix-24) | 1<<(Dim2xSubCMDiWinPS-24)
		famPath   = 1<<(DimPrimPathTraversal-24) | 1<<(DimPrimSensitivePath-24)
		famNet    = 1<<(DimPrimSSRFNetScheme-24) | 1<<(Dim2xSubOpenRedirect-24) | 1<<(Dim2xSubURLAuthorityRisk-24)
		famDeser  = 1<<(DimPrimDeserMagic-24) | 1<<(Dim2xSubDeserJavaJSON-24) | 1<<(Dim2xSubDeserPHPPy-24)
		famCode   = 1 << (DimPrimWebShellCode - 24)
		famPrompt = 1 << (DimPrimPromptInj - 24)
		famNoSQL  = 1 << (DimPrimNoSQLLDAP - 24)
		famPacker = 1 << (Dim2xEvasionPackerObfusc - 24)
	)
	for _, mask := range [...]uint64{famSQL, famXSS, famCmd, famPath, famNet, famDeser, famCode, famPrompt, famNoSQL, famPacker} {
		if singleFamily(v, mask) {
			return true
		}
	}
	return false
}

var directivesURLTerms = compileTerms("information_schema", "xp_cmdshell", "load_file", "outfile", "dumpfile", "pg_sleep", " from ")

// Search terms and their language evidence must belong to the same
// argument. A duplicate term or a second expression invalidates the match.
func literalSearchURL(rest []byte) bool {
	host, path, ok := bytes.Cut(rest, []byte("/"))
	if !ok || len(host) == 0 || len(host) >= 96 {
		return false
	}
	for _, c := range host {
		if !isWordByte(c) && c != '-' && c != '.' && c != ':' {
			return false
		}
	}
	route, args, ok := bytes.Cut(path, []byte("?"))
	if !ok || !(eqFoldASCII(route, "search") || eqFoldASCII(route, "s")) {
		return false
	}
	found := false
	for len(args) > 0 {
		arg, next, _ := bytes.Cut(args, []byte("&"))
		args = next
		key, value, ok := bytes.Cut(arg, []byte("="))
		if !ok || len(key) == 0 || len(value) == 0 {
			return false
		}
		for _, c := range key {
			if !isWordByte(c) && c != '-' {
				return false
			}
		}
		if !(eqFoldASCII(key, "q") || eqFoldASCII(key, "wd") || eqFoldASCII(key, "query")) {
			for _, c := range value {
				if !isWordByte(c) && c != '.' && c != '-' {
					return false
				}
			}
			continue
		}
		if found {
			return false
		}
		found = true
		highBytes := 0
		for _, c := range value {
			if c >= 128 {
				highBytes++
				continue
			}
			if !isWordByte(c) && c != ' ' && c != '+' && c != '-' && c != '.' && c != ':' {
				return false
			}
		}
		if highBytes < 6 || bytes.Contains(value, []byte("--")) ||
			directivesURLTerms.ContainsAny(value) {
			return false
		}
	}
	return found
}

func isBenignSearchURLOrProseSQL(b []byte) bool {
	if len(b) < 28 || len(b) > 1024 {
		return false
	}
	if hasPrefixFoldASCII(b, "https://") {
		return utf8.Valid(b) && literalSearchURL(b[8:])
	}
	if hasPrefixFoldASCII(b, "http://") {
		return utf8.Valid(b) && literalSearchURL(b[7:])
	}
	if len(b) >= 16 && hasPrefixFoldASCII(b, "javascript: ") {
		rest := trimASCIISpaceBytes(b[len("javascript: "):])
		words := 1
		okTitle := len(rest) >= 8
		for i := 0; i < len(rest); i++ {
			c := rest[i]
			if isASCIILetter(c) {
				continue
			}
			if c == ' ' && i > 0 && rest[i-1] != ' ' {
				words++
				continue
			}
			okTitle = false
			break
		}
		if okTitle && words >= 3 {
			return true
		}
	}
	if len(b) < 48 {
		return false
	}
	spaces := 0
	apostrophes := 0
	semicolons := 0
	hasSentencePunct := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c >= '0' && c <= '9' {
			return false
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			continue
		}
		switch c {
		case ' ':
			spaces++
		case ';':
			semicolons++
			if semicolons > 1 || i == 0 || i+2 >= len(b) || !isASCIILetter(b[i-1]) || b[i+1] != ' ' || !isASCIILetter(b[i+2]) {
				return false
			}
			hasSentencePunct = true
		case ',', ':', '.':
			if i+1 == len(b) && c == '.' && i >= 3 {
				hasSentencePunct = true
			} else if i+2 < len(b) && b[i+1] == ' ' && ((b[i+2] >= 'a' && b[i+2] <= 'z') || (b[i+2] >= 'A' && b[i+2] <= 'Z')) {
				hasSentencePunct = true
			}
		case '-':
			if i == 0 || i+1 >= len(b) || !isASCIILetter(b[i-1]) || !isASCIILetter(b[i+1]) {
				return false
			}
		case '\'':
			apostrophes++
			if apostrophes > 1 || i == 0 || i+1 >= len(b) || !isASCIILetter(b[i-1]) || !isASCIILetter(b[i+1]) {
				return false
			}
		default:
			return false
		}
	}
	return spaces >= 9 && hasSentencePunct
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
