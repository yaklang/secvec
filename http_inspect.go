//go:build minirehs_regions

package secvec

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// HTTPContextFlags explains evidence beyond the trained request model.
// Profile deviations are advisory unless ScreenInto receives a closed service.
type HTTPContextFlags uint16

const (
	HTTPEncodedNUL HTTPContextFlags = 1 << iota
	HTTPEncodedPath
	HTTPUnusualEncoding
	HTTPProxyReport
	HTTPUnknownRoute
	HTTPUnknownField
	HTTPUnexpectedType
	HTTPUnexpectedLength
	HTTPUnexpectedSymbols
	HTTPUnexpectedFieldCount
	HTTPRepeatedInvalidEncoding
	HTTPNestedURLEncoding
	HTTPActiveUpload
	HTTPUploadMarkup
	// HTTPExposureProbe identifies a retrieval of a backup, private
	// server file or source-control metadata. It does not imply success.
	HTTPExposureProbe
	// HTTPReportedResource is a blocked connection described in a
	// complete browser policy report. It does not authenticate its source.
	HTTPReportedResource
)

// HTTPInspection retains the unmodified model prediction. Alert and Review
// are mutually exclusive. A caller that discards Review loses coverage.
type HTTPInspection struct {
	HTTPMultiResult
	Signals       HTTPContextFlags
	Alert, Review bool
}

// InspectInto adds context checks to AnalyzeInto during the same payload pass.
// Pass nil for a site-independent inspection. Use one trusted baseline per
// virtual service. No inference call updates the profile.
func (m *HTTPMultiModel) InspectInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace) (HTTPInspection, error) {
	if w == nil {
		return HTTPInspection{}, errors.New("secvec: HTTP region workspace required")
	}
	c := &w.context
	c.active = true
	c.profile = profile
	defer c.reset()
	result, err := m.AnalyzeInto(raw, cfg, w)
	if err != nil {
		return HTTPInspection{}, err
	}
	alert, review := c.disposition(result.Prediction.IsAttack, result.Incomplete)
	return HTTPInspection{HTTPMultiResult: result, Signals: c.flags, Alert: alert, Review: review}, nil
}

func (c *httpContextState) disposition(alert, incomplete bool) (bool, bool) {
	if c.flags&(HTTPEncodedNUL|HTTPEncodedPath) != 0 {
		alert = true
	} else if alert && !incomplete && c.flags == 0 && c.telemetry.complete() {
		// Never turn an ambiguous proxy report into an unconditional pass.
		c.flags |= HTTPProxyReport
		alert = false
	}
	return alert, !alert && (c.flags != 0 || incomplete)
}

type pendingNavCandidate struct {
	index     int
	loc       ParamLocation
	tr        ragel.TrackKind
	navReg    int32
	destInfo  int32
	name      string
	depth     int
	isCarrier bool
}

type httpContextState struct {
	settings         settingPair
	islandAlert      HTTPAttribution
	relationAlert    HTTPAttribution
	relationDecision islandDecision
	pendingUpload    struct {
		index int
		loc   ParamLocation
		d     islandDecision
	}
	pendingNav           [8]pendingNavCandidate
	pendingNavCount      int
	islandOverflow       bool
	evidence             HTTPBehaviorEvidence
	fieldHint            HTTPBehaviorEvidence
	directive            HTTPBehaviorEvidence
	navigation           HTTPBehaviorEvidence
	evidenceTier         uint8
	mentionIndex         int // one-based, zero means no complete reference
	jsonBody             bool
	readPath             string
	readHit              bool
	retrieve             bool
	fields, cues         int
	candidateCues        int
	signalIndex          int
	signalLoc            ParamLocation
	conflict, page, xml  bool
	unresolvedConflict   bool
	structuralConflict   bool
	labelPath            bool // only one encoded-path signal, from a verified list
	active, form, screen bool
	decodeBytes          int
	contentDecoded       bool
	flags                HTTPContextFlags
	profile              *HTTPProfile
	route                *httpRouteProfile
	builder              *HTTPProfileBuilder
	telemetry            proxyEvidence
	securityReport       policyEvidence
}

func (c *httpContextState) reset() {
	if c.telemetry.active || c.telemetry.n != 0 || c.securityReport.active {
		*c = httpContextState{}
		return
	}
	// Preserve the already-zero 256B telemetry.entries array on the common path.
	c.settings = settingPair{}
	c.islandAlert = HTTPAttribution{}
	c.relationAlert = HTTPAttribution{}
	c.relationDecision = islandDecision{}
	c.pendingUpload.d = islandDecision{}
	c.pendingNavCount = 0
	c.islandOverflow = false
	c.evidence = HTTPBehaviorEvidence{}
	c.fieldHint = HTTPBehaviorEvidence{}
	c.directive = HTTPBehaviorEvidence{}
	c.navigation = HTTPBehaviorEvidence{}
	c.evidenceTier = 0
	c.mentionIndex = 0
	c.jsonBody = false
	c.readPath = ""
	c.readHit = false
	c.retrieve = false
	c.fields, c.cues, c.candidateCues = 0, 0, 0
	c.signalIndex, c.signalLoc = 0, ""
	c.conflict, c.page, c.xml = false, false, false
	c.unresolvedConflict, c.structuralConflict = false, false
	c.labelPath = false
	c.active, c.form, c.screen = false, false, false
	c.decodeBytes, c.contentDecoded = 0, false
	c.flags = 0
	c.profile, c.route, c.builder = nil, nil, nil
}

func (c *httpContextState) begin(fd *FlowDissection, b *httpParamBatch) {
	if c.screen {
		if b.regions.publishedBytes > 0 {
			c.readPath = fd.RawPath
		}
		if n := b.regions.pathLeaf; n > 0 && (fd.Method == "GET" || fd.Method == "HEAD") && fd.RawPath[0] == '/' {
			path := &b.wireIntegrity.path.facts
			if path.Last&(1<<vecplan.PathPrivateTarget) != 0 || path.Last&(1<<vecplan.PathBackslashKey) != 0 && vecplan.BackslashKeyTarget(n, path.Bytes, path.LastTagEnd) {
				c.flags |= HTTPExposureProbe
			} else {
				c.retrieve = true
			}
		}
		if b.regions.activeUpload {
			c.flags |= HTTPActiveUpload
		}
		if b.regions.uploadMarkup {
			c.flags |= HTTPUploadMarkup
		}
		if w := &b.wireIntegrity; w.alertKind != wireAlertNone && uint(w.alertSlot) < uint(len(b.slots)) {
			kind := HTTPBehaviorTrustHeaderPoison
			var tier uint8 = 3
			if w.alertKind == wireAlertSmuggling {
				kind = HTTPBehaviorSmuggling
				tier = 5
			} else if w.alertKind == wireAlertHPP {
				kind = HTTPBehaviorHPP
				tier = 3
			}
			c.evidence = HTTPBehaviorEvidence{
				Kind:     kind,
				Track:    ragel.TrackRaw,
				Index:    w.alertSlot,
				Location: b.slots[w.alertSlot].loc,
			}
			c.evidenceTier = tier
		}
	}
	if c.builder != nil {
		c.builder.endpoint = fd.EndpointTemplate
		return
	}
	if c.profile != nil && len(c.profile.routes) > 0 {
		c.route = c.profile.resolveRoute(fd.EndpointTemplate, c.profile.domainIntel)
		if c.route == nil {
			c.flags |= HTTPUnknownRoute
		}
	}
	media, _, _ := strings.Cut(fd.ContentType, ";")
	media = strings.TrimSpace(media)
	b.regions.historyReport = b.regions.historyReport && c.screen && fd.Method == "POST" && (media == "text/plain" || media == "application/x-ndjson") && b.regions.block[Dim2xHTTPWAFBypassHdr-88] == 0
	c.form = media == "application/x-www-form-urlencoded"
	c.jsonBody = media == "application/json"
	c.xml = media == "application/xml" || media == "text/xml"
	if fd.Method == "POST" && len(b.slots) > 0 && !b.stats.Incomplete && b.stats.InputBytes <= 16<<10 {
		c.telemetry.strict = c.screen
		c.telemetry.active = (!c.screen || b.regions.reportFramed) && media == "application/json" && b.regions.block[Dim2xHTTPWAFBypassHdr-88] == 0
		c.securityReport.active = c.screen && b.regions.policyFramed && media == "application/csp-report" &&
			b.regions.block[Dim2xHTTPWAFBypassHdr-88] == 0
	}
}

var bidiSyntax = ragel.BuildByteSetMask(".%:=<>\x60()\\$|{};#?&")
var foldedLetterSyntax = ragel.BuildByteSetMask("/\\%:=\"'<>\x60$|{}[];#&@")

// The low-byte decoder deliberately treats U+010A and U+010D as LF and
// CR. Its canonical track still participates in each detector. Avoid an
// additional encoding signal only for a complete textual value when every
// control has that exact origin. Require letter neighbours and forbid CRLF,
// other controls, header, path and assignment syntax.
func foldedLetters(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	n := st.LatinFoldHits
	if n < 2 || n != st.EvasionUnicodeHits || n != st.HexUniEsc || st.LatinInfixHits == 0 ||
		m.component != httpValueOnly || m.risk != 0 || m.identifier || m.truncated || m.broken || m.conflict ||
		!st.ValidUTF8 || !st.NormValidUTF8 || st.NullBytes != 0 || st.Ctrls != 0 || st.B64Len > 0 ||
		st.QueryPlusDecoded || st.NestedLayers > 2 || st.CommentHits != 0 || st.HTMLEntCount != 0 ||
		st.NormAlphas < 6 || st.NormSpaces-st.NormBlanks != n || st.BytesTotal-st.NormLen != 2*(st.URLEncBytes/3)+n {
		return false
	}
	ctrl := st.NormByteMask[0] & 0xffffffff
	if ctrl != 1<<'\r' && ctrl != 1<<'\n' || st.NormByteMask[1]>>63 != 0 ||
		httpValueIntersects(st.NormByteMask, foldedLetterSyntax) {
		return false
	}
	role, _ := assignFieldRole(m.keyFacts.role, f.loc, m.shape, m.fit)
	return role == HTTPRoleText && m.keyFacts.uses&useNavigation == 0
}

func (c *httpContextState) recordFieldSignal(index int, loc ParamLocation) {
	if index >= 0 && loc != "" && c.signalLoc == "" {
		c.signalIndex, c.signalLoc = index, loc
	}
}

// Use the decoder's final statistics while the Ragel lane is live. Legacy
// single-byte text is common. Do not alert on a UTF-8 error alone.
func (c *httpContextState) field(f httpParamRef, meta *httpFieldMeta, v *PVec2x, rank float32, st *ragel.StreamStats) {
	c.fieldAt(-1, f, meta, v, rank, st)
}

// observeDerivedEncoding mirrors fieldAt's encoding-evasion checks for fields
// already percent/form-decoded by GrammarStream's PercentView/FormView before
// FlowActionPlan ran on the effective (derived) view.
func (c *httpContextState) observeDerivedEncoding(index int, f httpParamRef, meta *httpFieldMeta, rawBytes, derivedBytes int, derivedMask [4]uint64, st *ragel.StreamStats) {
	if meta.truncated || (f.loc != LocQuery && f.loc != LocPath && !(f.loc == LocBody && meta.container == httpForm)) {
		return
	}
	if derivedMask[0]&1 != 0 || (st != nil && st.NullBytes > 0) {
		if index >= 0 && f.loc != "" {
			c.signalIndex, c.signalLoc = index, f.loc
		}
		c.flags |= HTTPEncodedNUL
	}
	if st == nil || rawBytes <= derivedBytes {
		return
	}
	// Each %XX escape shrinks rawBytes by 2 bytes relative to derivedBytes.
	urlEncBytes := ((rawBytes - derivedBytes) / 2) * 3
	const overlongLeadMask3 = uint64(1<<0) | uint64(1<<1) | (uint64(0x7ff) << 53) // 0xc0, 0xc1, 0xf5..0xff
	if c.screen && !st.ValidUTF8 && urlEncBytes >= 6 && st.HighBytes >= 2 &&
		st.RawByteMask[3]&overlongLeadMask3 != 0 && st.Spaces == 0 && st.Alphas > 0 {
		c.recordFieldSignal(index, f.loc)
		c.flags |= HTTPRepeatedInvalidEncoding
	}
	malformed := !st.ValidUTF8 && st.HighBytes >= 4 && urlEncBytes >= 12
	if malformed || st.EvasionUnicodeHits >= 2 {
		separator := st.RawByteMask[0]&(1<<'/') != 0 || st.RawByteMask[1]&(1<<('\\'-64)) != 0
		compact := st.Spaces == 0 && st.RawByteMask[0]&((1<<'.')|(1<<'%')) != 0
		if separator || compact {
			c.labelPath = c.flags&HTTPEncodedPath == 0 && meta.encodedLabels
			c.recordFieldSignal(index, f.loc)
			c.flags |= HTTPEncodedPath
		} else {
			c.flags |= HTTPUnusualEncoding
		}
	}
}

func (c *httpContextState) fieldAt(index int, f httpParamRef, meta *httpFieldMeta, v *PVec2x, rank float32, st *ragel.StreamStats) {
	if c.builder != nil || c.route != nil {
		if f.loc == LocQuery || f.loc == LocPath || f.loc == LocCookie ||
			(f.loc == LocBody && (meta.container == httpForm || meta.container == httpJSON || meta.container == httpMultipart || meta.container == httpRPC)) {
			c.shape(index, f, meta, v, st)
		}
	}
	if c.builder != nil {
		return
	}
	if c.screen {
		if f.loc == LocHeader && f.name == "referer" && meta.referencePage() {
			c.page = true
		}
		if meta.risk >= minHTTPValueRisk {
			c.cues++
			hasNul := st != nil && (st.NullBytes != 0 || (st.HasDecoded && st.NormByteMask[0]&1 != 0))
			if rank >= minHTTPValueRank || meta.risk >= .5 || hasNul {
				c.candidateCues++
			}
		} else if rank >= minHTTPValueRank {
			c.conflict = true
		}
		if meta.broken || meta.conflict || meta.truncated {
			c.conflict, c.unresolvedConflict, c.structuralConflict = true, true, true
		}
		if c.telemetry.active && !reportLiteral(f, meta, st) {
			c.conflict, c.unresolvedConflict, c.structuralConflict = true, true, true
		}
	}
	if c.telemetry.active {
		c.telemetry.field(f, meta, v, rank)
	}
	if st == nil || !st.HasDecoded || meta.truncated || (f.loc != LocQuery && f.loc != LocPath && !(f.loc == LocBody && meta.container == httpForm)) {
		return
	}
	mask := st.NormByteMask
	if st.NullBytes > 0 || mask[0]&1 != 0 {
		if index >= 0 && f.loc != "" {
			c.signalIndex, c.signalLoc = index, f.loc
		}
		c.flags |= HTTPEncodedNUL
	}
	// Count malformed sequences only in heavily escaped textual values with
	// component separators. Keep isolated encoding anomalies for review.
	malformed := !st.NormValidUTF8 && st.NormHighBytes >= 4 && st.URLEncBytes >= 12
	nestedLegacyHTTPURL := c.screen && f.loc != LocPath && st.NestedLayers >= 2 && st.NormSlashes >= 2 &&
		st.NormHighBytes >= 16 && mask[0]&(1<<':') != 0 && meta.risk == 0 &&
		st.NullBytes == 0 && mask[0]&0xffffffff == 0
	// Repeated escaped bytes with an impossible UTF-8 leading byte
	// are stronger evidence than a single legacy-charset character.
	if c.screen && !nestedLegacyHTTPURL && !st.NormValidUTF8 && st.NormOverlongLeads >= 2 && st.URLEncBytes >= 6 &&
		st.NormSpaces == 0 && st.NormAlphas > 0 {
		c.recordFieldSignal(index, f.loc)
		c.flags |= HTTPRepeatedInvalidEncoding
	}
	// A left/right mark next to digits or punctuation in multilingual prose
	// is not itself a path separator. Keep all other decoder and model evidence.
	const allowedBidiCtrls = uint64((1 << '\n') | (1 << '\r') | (1 << '\t'))
	if c.screen && st.BidiMarkHits >= 2 && st.BidiMarkHits == st.EvasionUnicodeHits &&
		f.loc != LocPath && meta.keyFacts.uses&useNavigation == 0 && meta.risk == 0 && !meta.broken && !meta.conflict &&
		st.ValidUTF8 && st.NormValidUTF8 && st.NormSpaces >= 2 && st.NormHighBytes >= 6 &&
		((st.NormSlashes <= 1 && mask[0]&0xffffffff == 0 && !httpValueIntersects(mask, bidiSyntax)) ||
			(st.NormTrim.FirstByte == '{' && st.NormTrim.LastByte == '}' && mask[0]&(1<<':') != 0 && mask[0]&0xffffffff == 0) ||
			(st.NormSlashes == 0 && (mask[0]&0xffffffff)&^allowedBidiCtrls == 0 && mask[1]&(1<<('\\'-64)) == 0 && mask[0]&((1<<'<')|(1<<'>')) == 0)) &&
		st.NullBytes == 0 && st.Ctrls == 0 && mask[1]>>63 == 0 {
		return
	}
	if c.screen && f.loc != LocPath && meta.keyFacts.uses&useNavigation == 0 && meta.risk == 0 && !meta.broken && !meta.conflict &&
		st.ValidUTF8 && st.NormValidUTF8 && st.NormTrim.FirstByte == '^' && st.RawBracketImb == 0 &&
		mask[1]&((1<<('['-64))|(1<<(']'-64))) == ((1<<('['-64))|(1<<(']'-64))) &&
		st.NullBytes == 0 && st.Ctrls == 0 && mask[0]&0xffffffff == 0 && mask[1]>>63 == 0 {
		return
	}
	if malformed || st.EvasionUnicodeHits >= 2 {
		if c.screen && f.loc != LocPath && st.LatinFoldHits >= 2 && foldedLetters(f, meta, st) {
			return
		}
		separator := mask[0]&(1<<'/') != 0 || mask[1]&(1<<('\\'-64)) != 0
		compact := st.NormSpaces == 0 && mask[0]&((1<<'.')|(1<<'%')) != 0
		// Embedded URLs may mix legacy encodings with UTF-8. Preserve
		// inspection of these ambiguous fields without asserting a path
		// attack on a decoding error alone. A stronger sibling still wins.
		nestedURL := nestedLegacyHTTPURL || (c.screen && st.NestedLayers >= 2 && st.NormSlashes >= 2 && st.NormHighBytes >= 16 &&
			mask[0]&(1<<':') != 0 && mask[0]&(1<<'=') != 0 && st.NormOverlongLeads == 0 &&
			meta.risk == 0 && mask[0]&0xffffffff == 0)
		if nestedURL {
			c.flags |= HTTPNestedURLEncoding
		} else if separator || compact {
			c.labelPath = c.flags&HTTPEncodedPath == 0 && meta.encodedLabels
			c.recordFieldSignal(index, f.loc)
			c.flags |= HTTPEncodedPath
		} else {
			c.flags |= HTTPUnusualEncoding
		}
	}
}

// Narrow evidence for browser network reports. The JSON parser supplies
// the parent and object offset for each leaf, including out-of-order lanes.
// Require matching proxy and timing fields. ScreenInto also understands
// interrupted entries with a matching explicit failure record. A conflicting
// field anywhere in N vetoes demotion, even when it was outside the top K.
type proxyEvidence struct {
	active, reporter, strict bool
	proxy                    netip.AddrPort
	n                        int
	entries                  [64]uint32
}

const (
	reportServer uint32 = 1 << iota
	reportProxy
	reportURL
	reportAge
	reportElapsed
	reportNetwork
	reportProtocol
	reportStatus
	reportRate
	reportCode
	reportQUIC
	reportNoServer
	reportNoProxy
	reportEmptyProtocol
	reportAborted
	reportFailure
	reportInterrupted
	reportInvalid
	reportRequired = reportServer | reportProxy | reportURL | reportAge | reportElapsed | reportNetwork | reportProtocol | reportStatus | reportRate
)

// Entry masks are accumulated out of order. Keep the two failure codes
// in disjoint bits so a status can only pair with its own custom_error.
const (
	proxyStatusShift = 18
	proxyErrorShift  = 21
	proxyCodeMask    = 7
)

func proxyFailureStatus(value string) uint32 {
	switch value {
	case "http.response.invalid_chunked_encoding":
		return 1
	case "tcp.connection.closed":
		return 2
	case "tcp.connection.reset":
		return 3
	case "tcp.connection.timed_out":
		return 4
	case "tcp.connection.failed":
		return 5
	case "ssl.protocol.error":
		return 6
	}
	return 0
}

func proxyFailureDetail(value string) uint32 {
	switch value {
	case "net::ERR_INVALID_CHUNKED_ENCODING":
		return 1
	case "net::ERR_CONNECTION_CLOSED":
		return 2
	case "net::ERR_CONNECTION_RESET":
		return 3
	case "net::ERR_CONNECTION_TIMED_OUT":
		return 4
	case "net::ERR_CONNECTION_FAILED":
		return 5
	case "net::ERR_SSL_PROTOCOL_ERROR":
		return 6
	}
	return 0
}

var reportRoot = jsonParent(0, nil, '{')
var reportEntries = jsonParent(jsonParent(reportRoot, []byte("entries"), '['), nil, '{')

var reportFailureParent = jsonParent(reportEntries, []byte("failure_data"), '{')

func (p *proxyEvidence) field(f httpParamRef, m *httpFieldMeta, v *PVec2x, rank float32) {
	if f.loc != LocBody {
		if f.loc != LocHeader || m.risk > 0 || rank >= .05 {
			p.active = false
		}
		return
	}
	if m.container != httpJSON || m.broken || m.conflict || m.truncated {
		p.active = false
		return
	}
	if m.depth == 1 && m.parent == reportRoot && f.name == "reporter" && f.value == "chrome" && !p.reporter {
		p.reporter = true
		return
	}
	failure := p.strict && m.depth == 4 && m.parent == reportFailureParent && f.name == "custom_error"
	if !failure && (m.depth != 3 || m.parent != reportEntries) || f.name != "server_ip" && (rank >= .05 || m.risk > 0 || v[Dim2xMultiPrimConfirm] > 0) {
		p.active = false
		return
	}
	var bit uint32
	switch f.name {
	case "custom_error":
		if failure {
			if f.value == "net::ERR_ABORTED" {
				bit = reportFailure | reportInterrupted
			} else if code := proxyFailureDetail(f.value); code != 0 {
				bit = reportFailure | code<<proxyErrorShift
			}
		}
	case "server_ip":
		if p.strict && f.value == "" {
			bit = reportServer | reportNoServer
			break
		}
		if len(f.value) > 48 || v[DimPrimSSRFNetScheme] == 0 {
			p.active = false
			return
		}
		addr, err := netip.ParseAddrPort(f.value)
		if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 || addr.Addr().Zone() != "" || (p.proxy.IsValid() && p.proxy != addr) {
			p.active = false
			return
		}
		p.proxy = addr
		bit = reportServer
	case "was_proxied":
		if f.value == "true" {
			bit = reportProxy
		} else if p.strict && f.value == "false" {
			bit = reportProxy | reportNoProxy
		}
	case "url":
		if len(f.value) > 8 && webPrefix(unsafeStrBytes(f.value)) == webTLS {
			bit = reportURL
		}
	case "request_age_ms":
		bit = reportAge
	case "request_elapsed_ms":
		bit = reportElapsed
	case "network_changed":
		if f.value == "false" || f.value == "true" {
			bit = reportNetwork
		}
	case "protocol":
		bit = reportProtocol
		if p.strict && f.value == "" {
			bit |= reportEmptyProtocol
		}
	case "status":
		bit = reportStatus
		if p.strict && f.value == "aborted" {
			bit |= reportAborted
		} else if code := proxyFailureStatus(f.value); p.strict && code != 0 {
			bit |= reportInvalid | code<<proxyStatusShift
		}
	case "sample_rate":
		bit = reportRate
	case "http_response_code":
		bit = reportCode
	case "quic_broken":
		bit = reportQUIC
	}
	if bit&(reportAge|reportElapsed|reportCode) != 0 && (len(f.value) > 20 || v[DimNumericPurity] != 1) {
		bit = 0
	}
	if bit == 0 || f.value == "" && bit&(reportNoServer|reportEmptyProtocol) == 0 {
		p.active = false
		return
	}
	// A direct ordinal uses the old 256-byte budget for 64 masks.
	// Keep the advisory API's historical cap and reject every duplicate.
	i := m.reportEntry - 1
	if uint(i) >= uint(len(p.entries)) || !p.strict && i >= 16 || p.entries[i]&bit != 0 {
		p.active = false
		return
	}
	p.n = max(p.n, i+1)
	p.entries[i] |= bit
}

func (p *proxyEvidence) complete() bool {
	if !p.active || !p.reporter || p.n == 0 || !p.proxy.IsValid() {
		return false
	}
	for i := 0; i < p.n; i++ {
		keys := p.entries[i]
		if keys&reportRequired != reportRequired || keys>>proxyStatusShift&proxyCodeMask != keys>>proxyErrorShift&proxyCodeMask {
			return false
		}
		if keys&(reportNoServer|reportNoProxy|reportEmptyProtocol|reportAborted|reportInterrupted) != 0 {
			const interrupted = reportFailure | reportAborted | reportNoServer | reportInterrupted
			if keys&interrupted != interrupted {
				return false
			}
		} else if (keys&reportInvalid != 0) != (keys&reportFailure != 0) {
			return false
		}
	}
	return true
}
