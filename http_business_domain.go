//go:build minirehs_regions

package secvec

import (
	"bytes"
	"errors"
	"strings"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

const (
	bdJWTPrefix = iota
	bdDotDot
	bdDashDash
	bdSlashStar
	bdCodeFence
	bdH1Prefix
	bdSubHeading
)

var businessDomainPatternPlan = func() *ragel.BytePatternPlan {
	p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
		Patterns: []ragel.BytePattern{
			{ID: bdJWTPrefix, Text: "eyJ"},
			{ID: bdDotDot, Text: ".."},
			{ID: bdDashDash, Text: "--"},
			{ID: bdSlashStar, Text: "/*"},
			{ID: bdCodeFence, Text: "```"},
			{ID: bdH1Prefix, Text: "# "},
			{ID: bdSubHeading, Text: "\n## "},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// HTTPParamDomain represents the 12-class semantic business data domain lattice
// learned per (route, location, parameter) in HTTPProfile.
type HTTPParamDomain uint16

const (
	HTTPDomainIntID        HTTPParamDomain = 1 << iota // Integer ID, page, count, offset
	HTTPDomainFloatAmount                              // Decimal currency, score, coordinate
	HTTPDomainUUID                                     // Standard UUID or 26-char Crockford ULID
	HTTPDomainHashToken                                // Hex digest, JWT, API token, or prefixed ID (ord_9f8a...)
	HTTPDomainTimestamp                                // ISO-8601 / RFC 3339 date or timestamp
	HTTPDomainEnumIdent                                // Short clean alphanumeric/underscore enum or boolean
	HTTPDomainContact                                  // Email address or phone number
	HTTPDomainURLPath                                  // Clean URL or relative URI path
	HTTPDomainNaturalText                              // Natural-language prose, search text, title, comment
	HTTPDomainJSONSubdoc                               // Embedded JSON object or array string
	HTTPDomainRichMarkup                               // CMS HTML or Markdown rich-text content
	HTTPDomainCodeQueryDSL                             // BI SQL console, GraphQL query, or source-code snippet
)

const (
	// HTTPDomainStrictScalarMask covers rigid machine-typed scalar domains that never
	// legitimately accept expression syntax, quotes, angle brackets, or path traversal.
	HTTPDomainStrictScalarMask = HTTPDomainIntID | HTTPDomainFloatAmount | HTTPDomainUUID |
		HTTPDomainHashToken | HTTPDomainTimestamp | HTTPDomainEnumIdent
)

// WithDomainIntelligence returns an immutable copy of p with active 12-class semantic
// domain-lattice detection (strict-scalar domain violation alerts + RichMarkup / CodeQueryDSL
// domain-coherent false-review suppression + dynamic route skeleton matching) enabled.
func (p *HTTPProfile) WithDomainIntelligence() (*HTTPProfile, error) {
	if p == nil || len(p.routes) == 0 {
		return nil, errors.New("secvec: populated HTTP profile required")
	}
	cp := *p
	cp.domainIntel = true
	if len(cp.skeletons) == 0 {
		cp.skeletons = make(map[string]*httpRouteProfile, len(cp.routes))
		for ep, rt := range cp.routes {
			sk := canonicalRouteSkeleton(ep)
			if cp.skeletons[sk] == nil {
				cp.skeletons[sk] = rt
			}
		}
	}
	return &cp, nil
}

// FieldDomain returns the learned 12-class HTTPParamDomain bitmask and observation sample
// count for a route parameter, supporting both exact endpoint templates and dynamic route folding.
func (p *HTTPProfile) FieldDomain(endpoint string, loc ParamLocation, name string) (HTTPParamDomain, int, bool) {
	if p == nil {
		return 0, 0, false
	}
	rt := p.resolveRoute(endpoint, true)
	if rt == nil {
		return 0, 0, false
	}
	var merged HTTPParamDomain
	maxSamples := 0
	found := false
	for k, rng := range rt.fields {
		if k.name == name && ((loc == LocBody) == k.body) && (loc == LocBody || k.location == loc || (k.location == "" && loc == LocQuery)) {
			merged |= rng.domains
			if rng.samples > maxSamples {
				maxSamples = rng.samples
			}
			found = true
		}
	}
	return merged, maxSamples, found
}

func (p *HTTPProfile) resolveRoute(endpoint string, allowSkeleton bool) *httpRouteProfile {
	if p == nil || len(p.routes) == 0 {
		return nil
	}
	if rt := p.routes[endpoint]; rt != nil {
		return rt
	}
	if allowSkeleton && (p.domainIntel || len(p.skeletons) > 0) {
		if rt := p.skeletons[canonicalRouteSkeleton(endpoint)]; rt != nil {
			return rt
		}
	}
	return nil
}

// canonicalRouteSkeleton folds dynamic path placeholders ({int}, {uuid}, {hex}, {suspect}),
// 26-char Crockford ULIDs, and prefixed entity IDs (e.g., ord_9f8a7b6c, usr-1049284) into `{*}`
// so mutated path-parameter attacks still bind to the route's learned business profile!
func canonicalRouteSkeleton(endpoint string) string {
	sp := strings.IndexByte(endpoint, ' ')
	var method, path string
	if sp > 0 {
		method, path = endpoint[:sp], endpoint[sp+1:]
	} else {
		path = endpoint
	}
	if path == "" || path == "/" {
		return endpoint
	}
	var b strings.Builder
	b.Grow(len(endpoint))
	if method != "" {
		b.WriteString(method)
		b.WriteByte(' ')
	}
	rem := strings.Trim(path, "/")
	if rem == "" {
		b.WriteByte('/')
		return b.String()
	}
	for len(rem) > 0 {
		var seg string
		if sl := strings.IndexByte(rem, '/'); sl >= 0 {
			seg, rem = rem[:sl], rem[sl+1:]
		} else {
			seg, rem = rem, ""
		}
		if seg == "" {
			continue
		}
		b.WriteByte('/')
		if isDynamicRouteSkeletonSeg(seg) {
			b.WriteString("{*}")
		} else {
			b.WriteString(ragel.FoldASCIIString(seg, false))
		}
	}
	return b.String()
}

func isDynamicRouteSkeletonSeg(seg string) bool {
	switch seg {
	case "{int}", "{uuid}", "{hex}", "{suspect}", "{*}":
		return true
	}
	sb := []byte(seg)
	if isSignedIntegerBytes(sb) || isUUIDSegBytes(sb) {
		return true
	}
	if len(sb) >= 16 {
		allHex := true
		for i := 0; i < len(sb); i++ {
			c := sb[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				allHex = false
				break
			}
		}
		if allHex {
			return true
		}
	}
	// 26-char Crockford Base32 ULID (0..9 A..Z excluding I, L, O, U)
	if len(seg) == 26 && seg[0] >= '0' && seg[0] <= '7' {
		ulid := true
		for i := 0; i < 26; i++ {
			c := seg[i]
			if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
				ulid = false
				break
			}
		}
		if ulid {
			return true
		}
	}
	// Prefixed entity token: e.g. "ord_9f8a7b6c5d", "cus-12345678", "tok_live_9a8b7c6d5e"
	if idx := strings.IndexAny(seg, "_-"); idx >= 2 && idx <= 8 && len(seg)-idx-1 >= 6 {
		tail := seg[idx+1:]
		digits := 0
		valid := true
		for i := 0; i < len(tail); i++ {
			c := tail[i]
			if c >= '0' && c <= '9' {
				digits++
			} else if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '-') {
				valid = false
				break
			}
		}
		if valid && digits >= 3 {
			return true
		}
	}
	return false
}

// classifyBusinessParamDomain classifies a single parameter value into the 12-class semantic lattice.
func classifyBusinessParamDomain(val string, v *PVec2x, st *ragel.StreamStats) HTTPParamDomain {
	s := strings.TrimSpace(val)
	n := len(s)
	if n == 0 {
		return HTTPDomainEnumIdent
	}
	b := []byte(s)

	// 1. Pure integer ID
	if isSignedIntegerBytes(b) {
		return HTTPDomainIntID
	}
	// 2. Float / decimal amount
	if isSignedFloatBytes(b) {
		return HTTPDomainFloatAmount
	}
	// 3. UUID or 26-char ULID
	if isUUIDSegBytes(b) || (n == 26 && isDynamicRouteSkeletonSeg(s)) {
		return HTTPDomainUUID
	}
	// 4. ISO-8601 / RFC 3339 date or timestamp
	if isISODateOrTimestamp(b) {
		return HTTPDomainTimestamp
	}
	// 5. JWT / Hex digest / Prefixed token
	if isHashOrTokenBytes(b) {
		return HTTPDomainHashToken
	}
	// 6. Email or phone contact
	if isEmailOrPhoneBytes(b) {
		return HTTPDomainContact
	}
	// 7. Embedded JSON subdocument
	if n >= 2 && ((b[0] == '{' && b[n-1] == '}') || (b[0] == '[' && b[n-1] == ']')) {
		return HTTPDomainJSONSubdoc
	}
	// 8. Clean URL or relative path
	if isCleanURLOrPathBytes(b) {
		return HTTPDomainURLPath
	}
	// 9. Code / Query DSL (SQL console, GraphQL query, or source code)
	if (v != nil && (v[Dim2xSuppressSourceCode] >= 0.45 || v[Dim2xSuppressMinifiedJS] >= 0.45)) ||
		looksLikeSQLOrGraphQLBusinessDSL(b) {
		return HTTPDomainCodeQueryDSL
	}
	// 10. Rich HTML / Markdown content
	if (v != nil && v[Dim2xSuppressArticleHTML] >= 0.40) || looksLikeRichMarkupContent(b) {
		return HTTPDomainRichMarkup
	}
	// 11. Short clean enum / identifier token (<= 32 bytes, [A-Za-z0-9_.-])
	if n <= 32 && isCleanEnumToken(b) {
		return HTTPDomainEnumIdent
	}
	// 12. Natural-language prose / search phrase
	_ = st
	return HTTPDomainNaturalText
}

func isSignedIntegerBytes(b []byte) bool {
	if len(b) == 0 || len(b) > 20 {
		return false
	}
	i := 0
	if b[0] == '-' || b[0] == '+' {
		if len(b) == 1 {
			return false
		}
		i = 1
	}
	for ; i < len(b); i++ {
		if b[i] < '0' || b[i] > '9' {
			return false
		}
	}
	return true
}

func isSignedFloatBytes(b []byte) bool {
	if len(b) < 3 || len(b) > 24 {
		return false
	}
	i := 0
	if b[0] == '-' || b[0] == '+' {
		i = 1
	}
	dots, digits := 0, 0
	for ; i < len(b); i++ {
		if b[i] == '.' {
			dots++
			if dots > 1 {
				return false
			}
			continue
		}
		if b[i] < '0' || b[i] > '9' {
			return false
		}
		digits++
	}
	return dots == 1 && digits >= 2
}

func isHashOrTokenBytes(b []byte) bool {
	n := len(b)
	// Hex digest (16..128 hex chars)
	if n >= 16 && n <= 128 {
		allHex := true
		for i := 0; i < n; i++ {
			c := b[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				allHex = false
				break
			}
		}
		if allHex {
			return true
		}
	}
	// JWT (3 dot-separated base64url segments starting with eyJ)
	if n >= 24 && businessDomainPatternPlan.MatchPrefix(b)&(1<<bdJWTPrefix) != 0 {
		dots := 0
		ok := true
		for i := 0; i < n; i++ {
			c := b[i]
			if c == '.' {
				dots++
				if dots > 2 {
					ok = false
					break
				}
				continue
			}
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				ok = false
				break
			}
		}
		if ok && dots == 2 {
			return true
		}
	}
	return isDynamicRouteSkeletonSeg(string(b))
}

func isEmailOrPhoneBytes(b []byte) bool {
	if len(b) >= 5 && len(b) <= 128 {
		if at := bytes.IndexByte(b, '@'); at > 0 && bytes.LastIndexByte(b, '@') == at && bytes.IndexByte(b[at+1:], '.') > 0 {
			ok := true
			for i := 0; i < len(b); i++ {
				c := b[i]
				if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '+' || c == '@') {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
	}
	if len(b) >= 7 && len(b) <= 20 && (b[0] == '+' || (b[0] >= '0' && b[0] <= '9')) {
		digits := 0
		ok := true
		for i := 0; i < len(b); i++ {
			c := b[i]
			if c >= '0' && c <= '9' {
				digits++
			} else if c != '+' && c != '-' && c != ' ' && c != '(' && c != ')' {
				ok = false
				break
			}
		}
		if ok && digits >= 7 {
			return true
		}
	}
	return false
}

func isCleanURLOrPathBytes(b []byte) bool {
	if len(b) < 2 || len(b) > 1024 {
		return false
	}
	if !(b[0] == '/' || httpHasPrefixFold(b, "https://") || httpHasPrefixFold(b, "http://")) {
		return false
	}
	if businessDomainPatternPlan.Scan(b)&(1<<bdDotDot) != 0 {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c <= ' ' || c >= 0x7f || c == '\'' || c == '"' || c == '<' || c == '>' || c == '`' || c == '$' || c == '{' || c == '}' || c == ';' || c == '|' || c == '\\' {
			return false
		}
	}
	return true
}

func looksLikeSQLOrGraphQLBusinessDSL(b []byte) bool {
	if looksLikeGraphQLQuery(b) {
		return true
	}
	if (httpHasPrefixFold(b, "select ") || httpHasPrefixFold(b, "with ")) && containsMIMEFoldASCII(b, " from ") {
		return true
	}
	return false
}

func looksLikeRichMarkupContent(b []byte) bool {
	if businessDomainPatternPlan.Scan(b)&((1<<bdCodeFence)|(1<<bdSubHeading)) != 0 ||
		businessDomainPatternPlan.MatchPrefix(b)&(1<<bdH1Prefix) != 0 {
		return true
	}
	for _, tag := range [...]string{"<p>", "</p>", "<div>", "</div>", "<ul>", "<li>", "<h1>", "<h2>", "<strong>", "<em>", "<br", "<blockquote"} {
		if containsMIMEFoldASCII(b, tag) {
			return true
		}
	}
	return false
}

func isCleanEnumToken(b []byte) bool {
	for i := 0; i < len(b); i++ {
		c := b[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

var (
	scalarEscapedOperatorsTerms = compileTerms("%27", "%22", "%3c", "%3e", "%00", "%2e%2e", "$ne", "$gt", "$where", "$regex")
	scalarBooleanOperatorsTerms = compileTerms(" or ", " and ", "union ", "select ")
)

// isStrictScalarDomainAttackViolation checks whether a parameter whose learned business
// history is 100% strict scalar (IntID, Float, UUID, HashToken, Timestamp, EnumIdent)
// received an injection operator breakout or probe token (catching low-context probes like
// "1'", "like", "TRUE", "$ne", "../", "{{7*7}}", ";id" with route-contextual precision!).
func isStrictScalarDomainAttackViolation(expectedDomains, observedDomain HTTPParamDomain, rawVal []byte) bool {
	if expectedDomains == 0 || expectedDomains&^HTTPDomainStrictScalarMask != 0 {
		return false
	}
	if observedDomain&expectedDomains != 0 {
		return false
	}
	if len(rawVal) == 0 {
		return false
	}
	// Operator / syntax breakout inside a strict scalar parameter
	for i := 0; i < len(rawVal); i++ {
		switch rawVal[i] {
		case '\'', '"', '`', '<', '>', ';', '|', '$', '{', '}', '(', ')', '\\', '\x00', '\r', '\n':
			return true
		}
	}
	if businessDomainPatternPlan.Scan(rawVal)&((1<<bdDotDot)|(1<<bdDashDash)|(1<<bdSlashStar)) != 0 ||
		scalarEscapedOperatorsTerms.ContainsAny(rawVal) {
		return true
	}
	// Boolean / SQL / fuzz probe words injected into a strictly numeric or UUID field!
	if expectedDomains&(HTTPDomainIntID|HTTPDomainFloatAmount|HTTPDomainUUID) == expectedDomains {
		trim := trimASCIISpaceBytes(rawVal)
		switch {
		case httpEqualFold(trim, "true"), httpEqualFold(trim, "false"), httpEqualFold(trim, "like"),
			httpEqualFold(trim, "null"), httpEqualFold(trim, "sleep"), httpEqualFold(trim, "admin"),
			scalarBooleanOperatorsTerms.ContainsAny(trim):
			return true
		}
	}
	return false
}

const (
	vetoDomainSensitive = iota
	vetoDomainMarkup
	vetoDomainDSL
)

var businessVetoTerms = compileTermGroups([][]string{
	vetoDomainSensitive: {
		"${jndi:", "<!entity", "\"@type\"", "\"$type\"", "xp_cmdshell", "into outfile",
		"into dumpfile", "pg_read_file", "load_file(",
	},
	vetoDomainMarkup: {
		"<script", "javascript:", "onerror=", "onload=", "onmouseover=", "onfocus=", "<svg",
		"<iframe",
	},
	vetoDomainDSL: {
		"<script", "javascript:", "onerror=", "onload=", "union select", "union all select",
		"pg_sleep(", "waitfor delay", "benchmark(", "extractvalue(", "updatexml(",
		"information_schema", "pg_catalog", "sqlite_master", "; drop ", "; delete ", "; insert ",
		"; update ", "; exec ", "' or '1'='1", "\" or \"1\"=\"1", " or 1=1",
	},
})

// isCoherentBusinessDomainField checks whether an elevated field on a RichMarkup or CodeQueryDSL
// route stays strictly within its learned business dialect with zero cross-domain exploit primitives.
func isCoherentBusinessDomainField(expectedDomains HTTPParamDomain, v *PVec2x, slot *httpValueSlot) bool {
	// Never suppress deserialization, JNDI, SSRF internal/metadata, XXE, command execution, path traversal, or WebShells!
	if v[DimPrimDeserMagic] >= 0.35 || v[DimPrimXXEEntity] >= 0.35 ||
		v[DimPrimCmdShellMeta] >= 0.45 || v[DimPrimCmdBinOS] >= 0.45 ||
		v[DimPrimPathTraversal] >= 0.45 || v[Dim2xSubURLAuthorityRisk] >= 0.50 ||
		v[DimPrimWebShellCode] >= 0.50 || v[Dim2xEvasionPackerObfusc] >= 0.50 {
		return false
	}
	if slot != nil && (slot.tracks.command || slot.tracks.subshell || slot.tracks.binary || slot.tracks.expression) {
		return false
	}
	var veto uint8
	if slot != nil {
		veto = slot.businessVeto
	}
	if veto&(1<<vetoDomainSensitive) != 0 {
		return false
	}

	if expectedDomains&HTTPDomainRichMarkup != 0 {
		// Permitted: benign HTML/Markdown formatting; Vetoed: active script/event-handler XSS or SQLi!
		if veto&(1<<vetoDomainMarkup) != 0 {
			return false
		}
		if v[DimPrimSQLDML] >= 0.65 && v[DimPrimTautology] >= 0.45 {
			return false
		}
		return true
	}

	if expectedDomains&HTTPDomainCodeQueryDSL != 0 {
		// Permitted: legitimate analytical SQL / GraphQL / code snippets;
		// Vetoed: XSS script injection, UNION/tautology/time-blind SQLi breakouts, or stacked DDL/DML!
		if veto&(1<<vetoDomainDSL) != 0 {
			return false
		}
		if v[DimPrimTautology] >= 0.60 || v[Dim2xSubSQLiUnionStack] >= 0.65 || v[Dim2xSubSQLiTimeError] >= 0.70 {
			return false
		}
		return true
	}

	return false
}

func (w *HTTPRegionWorkspace) isLearnedDomainCoherent(c *httpContextState, reg *HTTPRegion, slot *httpValueSlot) bool {
	if c == nil || c.profile == nil || !c.profile.domainIntel || c.route == nil ||
		c.route.samples < c.profile.minSamples || reg == nil || slot == nil || reg.Identifier {
		return false
	}
	if uint(reg.Index) >= uint(len(w.views.fields)) {
		return false
	}
	meta := &w.views.fields[reg.Index]
	legacyScoped := reg.Location == LocQuery || reg.Location == LocBody && (meta.container == httpForm || meta.container == httpJSON)
	locKey := ParamLocation("")
	if !legacyScoped {
		locKey = reg.Location
	}
	key := httpProfileKey{name: reg.Name, location: locKey, parent: meta.parent, container: meta.container, body: reg.Location == LocBody}
	expected := c.route.fields[key]
	if expected == nil || expected.samples < c.profile.minSamples {
		return false
	}
	if expected.domains&(HTTPDomainRichMarkup|HTTPDomainCodeQueryDSL) == 0 {
		return false
	}
	var pv PVec2x
	copy(pv[:], slot.vector[:len(pv)])
	return isCoherentBusinessDomainField(expected.domains, &pv, slot)
}

// HTTPExchangeOutcome classifies the closed-loop request + response interaction outcome.
type HTTPExchangeOutcome string

const (
	HTTPOutcomeNormalBusiness   HTTPExchangeOutcome = "normal_business"
	HTTPOutcomeExploitSucceeded HTTPExchangeOutcome = "exploit_succeeded"
	HTTPOutcomeExploitBlocked   HTTPExchangeOutcome = "exploit_blocked_or_failed"
	HTTPOutcomeSensitiveLeak    HTTPExchangeOutcome = "sensitive_response_leak"
	HTTPOutcomeReviewRequired   HTTPExchangeOutcome = "review_required"
)

// HTTPResponseLeakFlags identifies concrete impact signals observed in the paired HTTP response.
type HTTPResponseLeakFlags uint8

const (
	HTTPRespLeakStackOrSQL HTTPResponseLeakFlags = 1 << iota
	HTTPRespLeakSecretConfig
	HTTPRespLeakDirListing
	HTTPRespLeakCommandEcho
	HTTPRespLeakBulkDump
)

// HTTPExchangeAnalysis combines request-side deep detection with response-side impact confirmation.
type HTTPExchangeAnalysis struct {
	Request       DetectionResult       `json:"request"`
	StatusCode    int                   `json:"status_code"`
	Outcome       HTTPExchangeOutcome   `json:"outcome"`
	ResponseLeaks HTTPResponseLeakFlags `json:"response_leaks,omitempty"`
	TrafficClass  string                `json:"traffic_class"`
	VerifiedRead  bool                  `json:"verified_business_read"`
}

// AnalyzeExchangeInto evaluates a paired HTTP request and response in a closed loop,
// correlating request attack attribution with response execution echoes, leaks, or status denials.
func (d *HTTPDetector) AnalyzeExchangeInto(rawReq, rawResp []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace) (HTTPExchangeAnalysis, error) {
	reqRes, err := d.DetectResultInto(rawReq, cfg, profile, w, HTTPInputComplete)
	if err != nil {
		return HTTPExchangeAnalysis{Request: reqRes, Outcome: HTTPOutcomeReviewRequired}, err
	}
	out := HTTPExchangeAnalysis{
		Request:      reqRes,
		VerifiedRead: reqRes.Coverage.Complete && w.frame.batch.stats.VerifiedBusinessRead(),
	}
	if len(rawResp) > 0 {
		var status plans.StartLine
		_, remResp := plans.Start().Split(rawResp, true, &status)
		out.StatusCode = status.Code
		var respCT string
		var respCE []byte
		var respBody []byte
		for len(remResp) > 0 {
			var ln []byte
			ln, remResp = nextHTTPLine(remResp)
			if len(ln) == 0 {
				respBody = remResp
				break
			}
			k, v, ok := bytes.Cut(ln, []byte(":"))
			if !ok {
				continue
			}
			v = trimASCIISpaceBytes(v)
			switch {
			case httpEqualFold(trimASCIISpaceBytes(k), "content-type"):
				respCT = string(ragel.AppendFoldASCII(make([]byte, 0, len(v)), v, false))
			case httpEqualFold(trimASCIISpaceBytes(k), "content-encoding"):
				respCE = v
			}
		}
		if len(respBody) > 0 {
			if len(respCE) > 0 || hasGzipHeader(respBody) || hasZlibHeader(respBody) {
				if dec, ok := decompressHTTPBodyBounded(respBody, respCE, maxDeobfuscatedHTTPBodyBytes); ok {
					respBody = dec
				}
			}
			var hb [40]float32
			var sk httpTokenSketch
			w.frame.analyzeResponseBody2x(respBody, respCT, &hb, &sk)
			if hb[Dim2xHTTPLeakStackSQL-88] >= 0.55 {
				out.ResponseLeaks |= HTTPRespLeakStackOrSQL
			}
			if hb[Dim2xHTTPLeakSecret-88] >= 0.55 {
				out.ResponseLeaks |= HTTPRespLeakSecretConfig
			}
			if hb[Dim2xHTTPLeakDirList-88] >= 0.55 {
				out.ResponseLeaks |= HTTPRespLeakDirListing
			}
			if hb[Dim2xHTTPEchoCmd-88] >= 0.45 {
				out.ResponseLeaks |= HTTPRespLeakCommandEcho
			}
			if hb[Dim2xHTTPRespAmpDump-88] >= 0.80 {
				out.ResponseLeaks |= HTTPRespLeakBulkDump
			}
		}
	}

	switch {
	case reqRes.Alert:
		denied := out.StatusCode == 400 || out.StatusCode == 401 || out.StatusCode == 403 || out.StatusCode == 404 || out.StatusCode == 429
		if out.ResponseLeaks != 0 || (out.StatusCode >= 200 && out.StatusCode < 300 && (reqRes.Family == ClassAuthTamper || reqRes.Family == ClassCRLF)) {
			out.Outcome = HTTPOutcomeExploitSucceeded
			out.TrafficClass = TfcExploitSucceeded
		} else if denied || len(rawResp) > 0 {
			out.Outcome = HTTPOutcomeExploitBlocked
			out.TrafficClass = TfcExploitBlocked
		} else {
			out.Outcome = HTTPOutcomeExploitBlocked
			out.TrafficClass = TfcReconScan
		}
	case out.ResponseLeaks&(HTTPRespLeakSecretConfig|HTTPRespLeakCommandEcho|HTTPRespLeakDirListing|HTTPRespLeakStackOrSQL) != 0:
		out.Outcome = HTTPOutcomeSensitiveLeak
		out.TrafficClass = TfcSensitiveLeak
	case reqRes.Review || !reqRes.Coverage.Complete:
		out.Outcome = HTTPOutcomeReviewRequired
		out.TrafficClass = TfcNormalAPIClient
	default:
		out.Outcome = HTTPOutcomeNormalBusiness
		out.TrafficClass = TfcNormalUser
	}
	return out, nil
}
