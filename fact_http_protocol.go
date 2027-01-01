package secvec

import (
	"unsafe"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// httpProtocolFacts accumulates HTTP request/response protocol-level evidence
// strictly from single-pass minirehs FieldResult facts (Exact tokens,
// PropertyIdentity roles/classes/marks, and projected 128d field vectors)
// without re-scanning raw bytes or running string-matching header dissectors.
type jsonKeySlot struct {
	scopeID  int32
	normHash uint64
	valHash  uint64
	valLen   int32
	flags    uint16
	normLen  uint16
}

const (
	jsonKeyFlagEscaped uint16 = 1 << iota
	jsonKeyFlagPadded
	jsonKeyFlagSensitive
	jsonKeyFlagAuth
	jsonKeyFlagHasVal
)

type httpProtocolFacts struct {
	request               httpRequestEvidence
	response              httpResponseEvidence
	wire                  httpWireIntegrityState
	method                string
	protoVersion          string
	reqPath               string
	firstCT               string
	teRawVal              string
	connVal               string
	upgradeVal            string
	wsKeyVal              string
	wsVerVal              string
	h2SettingsVal         string
	hasWSKeyHdr           bool
	hasWSVerHdr           bool
	hasH2SettingsHdr      bool
	teHeaderChunked       bool
	smuggling             HTTPSmugglingFlags
	trust                 HTTPTrustHeaderFlags
	framingConflict       bool
	sawContentType        bool
	isMultipart           bool
	sawOpaque             bool
	ctCount               int
	opaqueDash            bool
	mpOpaqueStart         int
	mpOpaqueEnd           int
	lastHdrName           string
	trustConflictAlert    bool
	methodOverrideMut     bool
	pathWireAlert         httpWireAlertKind
	pathNormBeh           int32
	hostCount             int
	firstHostHash         uint64
	hostDomainHash        uint32
	xfhSet                bool
	xfhHostHash           uint64
	absURIHostSet         bool
	absURIHostHash        uint64
	clCount               int
	firstCLVal            int64
	hasValidCL            bool
	teCount               int
	teChunked             int
	authCount             int
	proxyAuthCount        int
	routeOverrideCount    int
	ipTrustCount          int
	cookieHdrCount        int
	cookieFragments       int
	cookieAnomalies       int
	cookieDuplicates      int
	cookieNamesIncomplete bool
	acceptCount           int
	acceptVals            [4]string
	seenHdrCount          int
	seenHdrNames          [32]string
	declaredTrCount       int
	declaredTrailers      [8]string
	bodyBytes             int64
	structuredBody        bool
	upgradeHasComma       bool
	hasEmbeddedBodyReq    bool
	bodyHasHeaderAfterBL  bool
	bodyHasChunkZeroTerm  bool
	bodyHasChunkTrailer   bool
	bodyHasMPDisp         bool
	bodyLeadingDash       bool
	queryHasBracket       bool
	queryOverrideCount    int
	queryOverrideHit      bool
	queryValueCount       int
	bodyValueCount        int
	curPartFnScript       bool
	curPartFnSafe         bool
	curPartCTDisguise     bool
	curPartCTExec         bool
	uploadBehavior        bool
	jsonSeen              bool
	jsonSawHeaders        bool
	jsonSawBody           bool
	jsonPendingCL         bool
	jsonPendingTE         bool
	jsonTupleExpectCL     bool
	jsonTupleExpectTE     bool
	jsonHaveCL            bool
	jsonHaveTE            bool
	jsonSmuggle           bool
	jsonParserDiff        bool
	jsonAuthTamper        bool
	jsonNoSQLOp           bool
	jsonRootScope         int32
	jsonRootScopeSet      bool
	jsonPendingNoSQLOp    uint8 // 1=$ne, 2=$gt/$gte/$lt/$lte/$nin, 3=$regex
	jsonPendingNoSQLScope int32
	jsonHeadersParent     int
	jsonPendingCLPar      int
	jsonPendingTEPar      int
	jsonFirstCL           int64
	jsonKeyCount          int
	jsonCurIdx            int
	jsonCurScope          int32
	jsonDupIdx            int
	jsonDupScope          int32
	jsonDupFlags          uint16
}

type httpParamConflictLedger struct {
	order       morpheme.IndexOrder
	names       [morpheme.MaxSymbolSlots]string
	firstSlot   [morpheme.MaxSymbolSlots]int
	count       int
	replacement int
	setting     uint8
	settingAt   int
	orderDirty  bool
}

func (a *httpParamConflictLedger) reset() {
	if a.orderDirty {
		a.order = morpheme.IndexOrder{}
		a.orderDirty = false
	}
	if a.count > 0 || a.replacement != 0 || a.settingAt != 0 {
		a.count = 0
		a.replacement = 0
		a.setting = 0
		a.settingAt = 0
	}
}

func (a *httpParamConflictLedger) ensureOrder() {
	if a.orderDirty {
		return
	}
	a.orderDirty = true
	for k := 0; k < a.count; k++ {
		if a.firstSlot[k] >= 0 {
			a.order.RecordPath(uint8(k+1), nil, a.firstSlot[k])
		}
	}
}

func (a *httpParamConflictLedger) identity(s string) uint8 {
	for i := 0; i < a.count; i++ {
		if a.names[i] == s {
			return uint8(i + 1)
		}
	}
	if a.count == len(a.names) {
		return 0
	}
	a.names[a.count] = s
	a.firstSlot[a.count] = -1
	a.count++
	return uint8(a.count)
}

func (a *httpParamConflictLedger) identityFold(s string) uint8 {
	sb := unsafe.Slice(unsafe.StringData(s), len(s))
	for i := 0; i < a.count; i++ {
		if eqFoldASCII(sb, a.names[i]) {
			return uint8(i + 1)
		}
	}
	if a.count == len(a.names) {
		return 0
	}
	a.names[a.count] = s
	a.firstSlot[a.count] = -1
	a.count++
	return uint8(a.count)
}

func (a *httpParamConflictLedger) checkFoldAuthorityConflict(root, keyMatch, val string, slotIdx int, slots []httpParamRef) {
	if a.setting != 0 {
		return
	}
	kb := unsafe.Slice(unsafe.StringData(keyMatch), len(keyMatch))
	rb := unsafe.Slice(unsafe.StringData(root), len(root))
	vb := unsafe.Slice(unsafe.StringData(val), len(val))
	for k := 0; k < a.count; k++ {
		if !eqFoldASCII(kb, a.names[k]) {
			continue
		}
		first := a.firstSlot[k]
		if a.orderDirty {
			var known bool
			first, known = a.order.FirstScalar(uint8(k + 1))
			if !known {
				continue
			}
		}
		if first >= 0 && first != slotIdx && first < len(slots) {
			fv := slots[first].value
			fb := unsafe.Slice(unsafe.StringData(fv), len(fv))
			if hppAuthorityConflict(rb, fb, vb) {
				a.setting, a.settingAt = uint8(k+1), slotIdx+1
				return
			}
		}
	}
}

func (a *httpParamConflictLedger) record(name string, val string, slotIdx int, slots []httpParamRef) {
	if len(name) == 0 || len(name) > 255 || len(val) == 0 || len(val) > morpheme.MaxVerifySpanBytes {
		return
	}
	if !((name[0] >= 'a' && name[0] <= 'z') || (name[0] >= 'A' && name[0] <= 'Z') || name[0] == '_') {
		return
	}
	i := 0
	for i < len(name) {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			i++
			continue
		}
		break
	}
	if i == 0 || i > morpheme.MaxVerifySpanBytes {
		return
	}
	root := name[:i]
	if i == len(name) && !a.orderDirty {
		owner := a.identity(root)
		if owner == 0 {
			return
		}
		idx := int(owner - 1)
		if a.firstSlot[idx] < 0 {
			a.firstSlot[idx] = slotIdx
			// Check case-folded duplicate authority conflicts (e.g. Role=user&role=admin).
			a.checkFoldAuthorityConflict(root, root, val, slotIdx, slots)
			return
		}
		if a.setting == 0 {
			first := a.firstSlot[idx]
			if first != slotIdx && first < len(slots) {
				rb := unsafe.Slice(unsafe.StringData(root), len(root))
				fv := slots[first].value
				fb := unsafe.Slice(unsafe.StringData(fv), len(fv))
				vb := unsafe.Slice(unsafe.StringData(val), len(val))
				if hppAuthorityConflict(rb, fb, vb) {
					a.setting, a.settingAt = owner, slotIdx+1
				}
			}
		}
		return
	}
	a.ensureOrder()
	var path [morpheme.MaxExprStackDepth]morpheme.IndexStep
	depth := 0
	if i < len(name) {
		if name[i] == '.' {
			// Dotted key isolates the root, while still tracking duplicate dotted authority paths
			// such as user.role=guest&user.role=admin.
			owner := a.identity(root)
			if owner != 0 {
				a.order.Isolate(owner)
			}
			lastDot := i
			validDotted := true
			for j := i + 1; j < len(name); j++ {
				c := name[j]
				if c == '.' {
					if j == lastDot+1 {
						validDotted = false
						break
					}
					lastDot = j
					continue
				}
				if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
					validDotted = false
					break
				}
			}
			if validDotted && lastDot+1 < len(name) {
				lastSeg := name[lastDot+1:]
				fullOwner := a.identityFold(name)
				if fullOwner != 0 {
					fidx := int(fullOwner - 1)
					if a.firstSlot[fidx] < 0 {
						a.firstSlot[fidx] = slotIdx
						a.order.RecordPath(fullOwner, nil, slotIdx)
					} else if a.setting == 0 {
						first := a.firstSlot[fidx]
						if first != slotIdx && first < len(slots) {
							sb := unsafe.Slice(unsafe.StringData(lastSeg), len(lastSeg))
							fv := slots[first].value
							fb := unsafe.Slice(unsafe.StringData(fv), len(fv))
							vb := unsafe.Slice(unsafe.StringData(val), len(val))
							if hppAuthorityConflict(sb, fb, vb) {
								a.setting, a.settingAt = fullOwner, slotIdx+1
							}
						}
					}
				}
			}
			return
		}
		for i < len(name) {
			if name[i] != '[' || depth >= len(path) {
				return
			}
			i++
			t := &path[depth]
			if i < len(name) && name[i] == ']' {
				t.Kind = morpheme.IndexAppend
				i++
			} else if i < len(name) && name[i] >= '0' && name[i] <= '9' {
				if name[i] == '0' && i+1 < len(name) && name[i+1] >= '0' && name[i+1] <= '9' {
					return
				}
				var num uint64
				for i < len(name) && name[i] >= '0' && name[i] <= '9' {
					num = num*10 + uint64(name[i]-'0')
					if num >= 1<<31 {
						return
					}
					i++
				}
				if i >= len(name) || name[i] != ']' {
					return
				}
				t.Kind = morpheme.IndexExplicit
				t.Slot = uint32(num)
				i++
			} else if i < len(name) && ((name[i] >= 'a' && name[i] <= 'z') || (name[i] >= 'A' && name[i] <= 'Z') || name[i] == '_') {
				ms := i
				for i < len(name) && ((name[i] >= 'a' && name[i] <= 'z') || (name[i] >= 'A' && name[i] <= 'Z') || (name[i] >= '0' && name[i] <= '9') || name[i] == '_') {
					i++
				}
				if i >= len(name) || name[i] != ']' || i-ms > 64 {
					return
				}
				mid := a.identity(name[ms:i])
				if mid == 0 {
					return
				}
				t.Kind = morpheme.IndexMember
				t.Slot = uint32(mid)
				i++
			} else {
				return
			}
			depth++
		}
	}
	owner := a.identity(root)
	if owner == 0 {
		return
	}
	prev, ok := a.order.RecordPath(owner, path[:depth], slotIdx)
	if ok && depth > 0 && prev >= 0 && a.replacement == 0 && prev < len(slots) && slots[prev].value != val {
		a.replacement = slotIdx + 1
	}
	if ok && depth == 0 && a.setting == 0 {
		if first, known := a.order.FirstScalar(owner); known && first != slotIdx && first < len(slots) {
			rb := unsafe.Slice(unsafe.StringData(root), len(root))
			fv := slots[first].value
			fb := unsafe.Slice(unsafe.StringData(fv), len(fv))
			vb := unsafe.Slice(unsafe.StringData(val), len(val))
			if hppAuthorityConflict(rb, fb, vb) {
				a.setting, a.settingAt = owner, slotIdx+1
			}
		} else {
			a.checkFoldAuthorityConflict(root, root, val, slotIdx, slots)
		}
	}
}

func (a *httpParamConflictLedger) selectedReplacement() int {
	if a.replacement != 0 {
		return a.replacement
	}
	if a.setting != 0 {
		if !a.orderDirty {
			return a.settingAt
		}
		if _, ok := a.order.FirstScalar(a.setting); ok {
			return a.settingAt
		}
	}
	return 0
}

func eqFoldTrimJSONKey(s, want string) bool {
	i, j := 0, len(s)
	for i < j && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	for j > i && (s[j-1] == ' ' || s[j-1] == '\t') {
		j--
	}
	if j-i != len(want) {
		return false
	}
	for k := 0; k < len(want); k++ {
		c := s[i+k]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != want[k] {
			return false
		}
	}
	return true
}

func parseStrictJSONSignedInt(s string) (int64, bool) {
	if len(s) == 0 || len(s) > 20 {
		return 0, false
	}
	neg := false
	i := 0
	if s[0] == '-' {
		neg = true
		i = 1
		if i >= len(s) {
			return 0, false
		}
	}
	var n int64
	for ; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		if n > (1<<62)/10 {
			return 0, false
		}
		n = n*10 + int64(c-'0')
	}
	if neg {
		return -n, true
	}
	return n, true
}

func (p *httpProtocolFacts) recordJSONCL(val string) {
	if n, ok := parseStrictJSONSignedInt(val); ok {
		if n < 0 {
			p.jsonSmuggle = true
		} else if p.jsonHaveCL && n != p.jsonFirstCL {
			p.jsonSmuggle = true
		}
		p.jsonHaveCL = true
		p.jsonFirstCL = n
		if p.jsonHaveTE {
			p.jsonSmuggle = true
		}
		return
	}
	if len(val) > 0 && val != "null" && val != "true" && val != "false" {
		p.jsonSmuggle = true
	}
}

func fnv1aString(s string) uint64 {
	const (
		offset64 uint64 = 14695981039346656037
		prime64  uint64 = 1099511628211
	)
	h := offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}

func normAuthorityHostHash(s string) (full uint64, domain30 uint32, ok bool) {
	i, j := 0, len(s)
	for i < j && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	for j > i && (s[j-1] == ' ' || s[j-1] == '\t') {
		j--
	}
	if i >= j {
		return 0, 0, false
	}
	auth := s[i:j]
	// Strip default :80 / :443 port and trailing dot for host comparison.
	host := auth
	if auth[0] != '[' {
		if colon := findStringByte(auth, ':'); colon > 0 {
			port := auth[colon+1:]
			if port == "80" || port == "443" {
				auth = auth[:colon]
			}
			host = auth[:colon]
		}
	}
	if len(host) > 1 && host[len(host)-1] == '.' {
		host = host[:len(host)-1]
	}
	if len(host) == 0 {
		return 0, 0, false
	}
	const (
		offset64 uint64 = 14695981039346656037
		prime64  uint64 = 1099511628211
	)
	h := offset64
	for k := 0; k < len(auth); k++ {
		c := auth[k]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		h ^= uint64(c)
		h *= prime64
	}
	// Registrable suffix matching sameNavigationDomain().
	suf := host
	if host[0] != '[' {
		lastDot := -1
		for k := len(host) - 1; k >= 0; k-- {
			if host[k] == '.' {
				lastDot = k
				break
			}
		}
		if lastDot > 0 && !(host[len(host)-1] >= '0' && host[len(host)-1] <= '9') {
			prevDot := -1
			for k := lastDot - 1; k >= 0; k-- {
				if host[k] == '.' {
					prevDot = k
					break
				}
			}
			if len(host)-lastDot == 3 && lastDot-prevDot <= 4 && prevDot > 0 {
				p2 := -1
				for k := prevDot - 1; k >= 0; k-- {
					if host[k] == '.' {
						p2 = k
						break
					}
				}
				prevDot = p2
			}
			suf = host[prevDot+1:]
		}
	}
	dh := uint32(2166136261)
	for k := 0; k < len(suf); k++ {
		c := suf[k]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		dh ^= uint32(c)
		dh *= 16777619
	}
	d30 := dh & 0x3fffffff
	if d30 == 0 {
		d30 = 1
	}
	return h, d30, true
}

func findStringByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

func isStrictUnsignedDecimal(s string) bool {
	i, j := 0, len(s)
	for i < j && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	for j > i && (s[j-1] == ' ' || s[j-1] == '\t') {
		j--
	}
	if i >= j || j-i > 18 {
		return false
	}
	for k := i; k < j; k++ {
		if s[k] < '0' || s[k] > '9' {
			return false
		}
	}
	return true
}

func normAuthorityHostHashBytes(s []byte) (full uint64, domain30 uint32, ok bool) {
	return normAuthorityHostHash(unsafe.String(unsafe.SliceData(s), len(s)))
}

func parseStrictUnsignedInt(s string) (val int64, leadingZero bool, ok bool) {
	i, j := 0, len(s)
	for i < j && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	for j > i && (s[j-1] == ' ' || s[j-1] == '\t') {
		j--
	}
	n := j - i
	if n <= 0 || n >= 16 {
		return 0, n >= 16, false
	}
	if n > 1 && s[i] == '0' {
		leadingZero = true
	}
	var v int64
	for k := i; k < j; k++ {
		c := s[k]
		if c < '0' || c > '9' {
			return 0, leadingZero, false
		}
		v = v*10 + int64(c-'0')
	}
	return v, leadingZero, true
}

func (p *httpProtocolFacts) observeMethodWire(method string) {
	if method == "PRI" || method == "CONNECT" || method == "TRACE" || method == "TRACK" || method == "DEBUG" {
		p.smuggling |= HTTPSmuggleTEObfuscated
		return
	}
	for i := 0; i < len(method); i++ {
		if method[i] >= 'a' && method[i] <= 'z' {
			p.smuggling |= HTTPSmuggleTEObfuscated
			return
		}
	}
}

func (p *httpProtocolFacts) observeProtocolWire(proto string) {
	p.protoVersion = proto
	if len(proto) == 0 {
		return
	}
	switch proto {
	case "HTTP/1.1", "HTTP/2", "HTTP/2.0", "HTTP/3", "HTTP/0.9":
	case "HTTP/1.0":
		if p.method == "DELETE" || p.method == "PUT" || p.method == "PATCH" {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
	default:
		// Match plans/http_start.go: only flag unusual HTTP version tokens
		// matching (?i:http/)[.0-9]+ within MaxSuffix (9 bytes). Non-HTTP
		// protocol strings remain coverage-incomplete/review, not smuggling.
		if len(proto) >= 6 && len(proto) <= 9 &&
			(proto[0] == 'H' || proto[0] == 'h') &&
			(proto[1] == 'T' || proto[1] == 't') &&
			(proto[2] == 'T' || proto[2] == 't') &&
			(proto[3] == 'P' || proto[3] == 'p') &&
			proto[4] == '/' {
			validVer := true
			for i := 5; i < len(proto); i++ {
				if (proto[i] < '0' || proto[i] > '9') && proto[i] != '.' {
					validVer = false
					break
				}
			}
			if validVer {
				p.smuggling |= HTTPSmuggleTEObfuscated
			}
		}
	}
}

func (p *httpProtocolFacts) observeTargetWire(target string, raw []byte, mask *[4]uint64) {
	p.reqPath = target
	if q := findStringByte(target, '?'); q >= 0 {
		p.reqPath = target[:q]
	}
	p.wire.reqPath = unsafe.Slice(unsafe.StringData(p.reqPath), len(p.reqPath))
	p.wire.reqMethod = p.method
	if mask != nil {
		// Control/whitespace/fragment inside request target line.
		if mask[0]&(uint64(0xffffffff)|(1<<' ')|(1<<'#')) != 0 {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
		pathBytes := p.wire.reqPath
		const pathTrig0 = (1 << '%') | (1 << ';') | (1 << '.')
		if len(pathBytes) > 0 && (mask[0]&pathTrig0 != 0 || mask[2]|mask[3] != 0 || (len(pathBytes) >= 2 && pathBytes[0] == '/' && pathBytes[1] == '/')) {
			lo, _ := vecplan.WholePathMask().Matches(pathBytes)
			if lo&(1<<vecplan.PathWireAnomaly) != 0 {
				p.pathWireAlert = wireAlertSmuggling
			} else if lo&(1<<vecplan.PathSeparator) != 0 {
				if lo&(1<<vecplan.PathWirePercent) != 0 && len(pathBytes) <= 1024 {
					var pbuf [1024]byte
					if vecplan.DecodedPrivilege(urlUnquoteLoose(pathBytes, false, pbuf[:0])) {
						p.pathWireAlert = wireAlertHPP
					}
				} else if lo&(1<<vecplan.PathPrivilege) != 0 {
					p.pathWireAlert = wireAlertHPP
				}
			}
			if p.pathNormBeh == 0 && (mask[0]&(1<<'%'|1<<';'|1<<'.') != 0 || (len(pathBytes) >= 2 && pathBytes[0] == '/' && pathBytes[1] == '/')) {
				if np := pathNormalizationProofMasked(pathBytes, true, mask); np.family != "" {
					p.pathNormBeh = scalarBehCode(np.family)
				}
			}
		}
	}
	// Detect absolute-URI target (http://host/... or https://host/...) for Host conflict check.
	var rest string
	if len(target) > 8 && (target[0] == 'h' || target[0] == 'H') {
		if eqFoldTrimJSONKey(target[:7], "http://") {
			rest = target[7:]
		} else if len(target) > 9 && eqFoldTrimJSONKey(target[:8], "https://") {
			rest = target[8:]
		}
	}
	if len(rest) == 0 {
		return
	}
	end := len(rest)
	for k := 0; k < len(rest); k++ {
		if rest[k] == '/' || rest[k] == '?' || rest[k] == '#' {
			end = k
			break
		}
	}
	if end > 0 {
		if h, _, ok := normAuthorityHostHash(rest[:end]); ok {
			p.absURIHostSet = true
			p.absURIHostHash = h
			if p.hostCount > 0 && p.firstHostHash != h {
				p.trust |= HTTPTrustHostAuthorityConflict
				p.trustConflictAlert = true
			}
		}
	}
}

func isProtocolObservedHeaderRole(role ragel.Role) bool {
	switch role {
	case plans.HeaderContentLength, plans.HeaderTransferEncoding, plans.HeaderTE,
		plans.HeaderTrailer, plans.HeaderConnection, plans.HeaderUpgrade,
		plans.HeaderWebSocketKey, plans.HeaderWebSocketVersion, plans.HeaderHTTP2Settings,
		plans.HeaderAccept, plans.HeaderContentType, plans.HeaderAPIKey,
		plans.HeaderAdmin, plans.HeaderPrincipal, plans.HeaderFrom,
		plans.HeaderForwardedPrefix, plans.HeaderRequestedWith, plans.HeaderIPAlias,
		plans.HeaderResponseOnly, plans.HeaderHost, plans.HeaderTrust:
		return true
	}
	return false
}

func (p *httpProtocolFacts) observeFastBody(part ragel.FlowPart, rawLen int, st *ragel.CompactZeroStats, fl *payloadFlagIDs) {
	if part == plans.FlowBody || part == plans.FlowOpaque {
		p.bodyBytes += int64(rawLen)
		if st != nil && fl != nil && rawLen > 0 {
			if st.Flag(fl.bodyEmbeddedHTTP) {
				p.hasEmbeddedBodyReq = true
			}
			if p.teCount > 0 {
				if st.Flag(fl.bodyChunkZeroTerm) {
					p.bodyHasChunkZeroTerm = true
				}
				if st.Flag(fl.bodyChunkTrailer) {
					p.bodyHasChunkTrailer = true
				}
				if st.RawTrim.FirstByte == '-' && st.Flag(fl.bodyMPDisp) {
					p.bodyHasMPDisp = true
				}
			}
			if p.method == "GET" && p.clCount == 0 && p.teCount == 0 && rawLen <= 512 &&
				st.Flag(fl.bodyHeaderCand) && st.RawByteMask[0]&(1<<'\n') == 0 {
				p.bodyHasHeaderAfterBL = true
			}
		}
		return
	}
	p.structuredBody = true
	p.bodyBytes += int64(rawLen)
}

func isContradictoryAcceptPair(accepts [][]byte) bool {
	hasHTML, hasJSON := false, false
	for _, a := range accepts {
		if containsMIMEFoldASCII(a, "*/*") {
			return false
		}
		if containsMIMEFoldASCII(a, "text/html") {
			hasHTML = true
		}
		if containsMIMEFoldASCII(a, "application/json") {
			hasJSON = true
		}
	}
	return hasHTML && hasJSON
}

func (p *httpProtocolFacts) observeHeaderValue(propRole ragel.Role, propClass ragel.Class, hdrName, text string, raw []byte, rawMask *[4]uint64, boundaryDash, fwdPrefixDanger, untrustedEdge bool) {
	switch propRole {
	case plans.HeaderContentLength:
		v, leadingZero, ok := parseStrictUnsignedInt(text)
		if !ok || leadingZero {
			p.smuggling |= HTTPSmuggleCLConflict
			p.framingConflict = true
		} else if p.hasValidCL && p.firstCLVal != v {
			p.smuggling |= HTTPSmuggleCLConflict
			p.framingConflict = true
		} else if !p.hasValidCL {
			p.hasValidCL = true
			p.firstCLVal = v
		}
	case plans.HeaderTransferEncoding:
		p.teRawVal = text
		if eqFoldTrimJSONKey(text, "chunked") {
			p.teChunked++
			// Check for non-canonical padding/controls in TE value.
			for i := 0; i < len(text); i++ {
				c := text[i]
				if c < 0x20 || c == 0x7f || (c == ' ' && i+1 < len(text) && text[i+1] == ' ') {
					p.smuggling |= HTTPSmuggleTEObfuscated
					break
				}
			}
			if len(text) > 0 && (text[len(text)-1] == ' ' || text[len(text)-1] == '\t') {
				p.smuggling |= HTTPSmuggleTEObfuscated
			}
		} else if len(text) > 0 {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
	case plans.HeaderTE:
		if containsMIMEFoldASCII(raw, "chunked") {
			p.teHeaderChunked = true
		}
	case plans.HeaderTrailer:
		rem := raw
		for len(rem) > 0 {
			tk, tail, more := takeOperand(rem, ',')
			tk = trimASCIISpaceBytes(tk)
			if len(tk) > 0 {
				if plans.ForbiddenTrailerName(tk) {
					p.smuggling |= HTTPSmuggleTrailerFraming
				}
				if p.declaredTrCount < len(p.declaredTrailers) {
					p.declaredTrailers[p.declaredTrCount] = unsafe.String(unsafe.SliceData(tk), len(tk))
					p.declaredTrCount++
				}
			}
			if !more {
				break
			}
			rem = tail
		}
	case plans.HeaderConnection:
		p.connVal = text
		if !eqFoldTrimJSONKey(text, "keep-alive") && !eqFoldTrimJSONKey(text, "close") &&
			(containsMIMEFoldASCII(raw, "x-admin") || containsMIMEFoldASCII(raw, "x-auth") || containsMIMEFoldASCII(raw, "x-forwarded")) {
			p.trust |= HTTPTrustMultiHeaderConflict
			p.trustConflictAlert = true
		}
	case plans.HeaderUpgrade:
		p.upgradeVal = text
		if rawMask != nil && rawMask[0]&(1<<',') != 0 {
			p.upgradeHasComma = true
		}
	case plans.HeaderWebSocketKey:
		p.wsKeyVal, p.hasWSKeyHdr = text, true
	case plans.HeaderWebSocketVersion:
		p.wsVerVal, p.hasWSVerHdr = text, true
	case plans.HeaderHTTP2Settings:
		p.h2SettingsVal, p.hasH2SettingsHdr = text, true
	case plans.HeaderAccept:
		if p.acceptCount < len(p.acceptVals) {
			p.acceptVals[p.acceptCount] = text
			p.acceptCount++
		}
	case plans.HeaderContentType:
		if p.ctCount == 1 {
			p.firstCT = text
		} else if p.ctCount > 1 && len(text) > 0 && len(p.firstCT) > 0 && !eqFoldTrimJSONKey(text, p.firstCT) {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
		if containsMIMEFoldASCII(raw, "multipart/") {
			p.isMultipart = true
		}
		if boundaryDash && len(raw) >= 11 &&
			((raw[len(raw)-2] == '-' && raw[len(raw)-1] == '-') ||
				(raw[len(raw)-3] == '-' && raw[len(raw)-2] == '-' && raw[len(raw)-1] == '"')) {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
	case plans.HeaderAPIKey:
		if eqFoldTrimJSONKey(text, "null") {
			p.trust |= HTTPTrustMultiHeaderConflict
			p.trustConflictAlert = true
		}
	case plans.HeaderAdmin:
		if isBoolTrueVal(trimASCIISpaceBytes(raw)) {
			p.trust |= HTTPTrustRouteOverride
			p.trustConflictAlert = true
		}
	case plans.HeaderPrincipal:
		if isHighRoleVal(trimASCIISpaceBytes(raw)) {
			p.trust |= HTTPTrustRouteOverride
			p.trustConflictAlert = true
		}
	case plans.HeaderFrom:
		if httpHasPrefixFold(trimASCIISpaceBytes(raw), "admin@") {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
	case plans.HeaderForwardedPrefix:
		if fwdPrefixDanger {
			p.trust |= HTTPTrustRouteOverride
			p.trustConflictAlert = true
		}
	case plans.HeaderRequestedWith:
		if rawMask != nil && rawMask[0]&(1<<';') != 0 {
			p.trust |= HTTPTrustSyntaxInjection
		}
	case plans.HeaderIPAlias:
		if containsMIMEFoldASCII(raw, "127.0.0.1") || containsMIMEFoldASCII(raw, "localhost") {
			p.trust |= HTTPTrustLoopbackSpoof
			p.trustConflictAlert = true
		}
	case plans.HeaderResponseOnly:
		if len(trimASCIISpaceBytes(raw)) > 0 {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
	case plans.HeaderHost:
		p.hostCount++
		if p.wire.inspectHostHeader(raw, false) {
			p.trust |= p.wire.trust
			p.trustConflictAlert = true
		}
		if _, poisoned := p.wire.inspectAuthority(raw, false); poisoned {
			p.trust |= p.wire.trust
			p.trustConflictAlert = true
		}
		if h, d30, ok := normAuthorityHostHash(text); ok {
			if p.hostCount == 1 {
				p.firstHostHash = h
				p.hostDomainHash = d30
				if p.xfhSet && p.xfhHostHash != h {
					p.trust |= HTTPTrustHostAuthorityConflict
					p.trustConflictAlert = true
				}
				if p.absURIHostSet && p.absURIHostHash != h {
					p.trust |= HTTPTrustHostAuthorityConflict
					p.trustConflictAlert = true
				}
			} else if p.firstHostHash != h {
				p.trust |= HTTPTrustHostAuthorityConflict
				p.trustConflictAlert = true
			}
		}
	case plans.HeaderTrust:
		kind := plans.TrustHeaderKind(propClass & plans.HeaderTrustKindMask)
		p.wire.inspectTrustHeader(kind, hdrName, raw, -1, untrustedEdge)
		p.trust |= p.wire.trust
		if p.wire.alertKind == wireAlertTrustHeader {
			p.trustConflictAlert = true
		}
		switch kind {
		case plans.TrustHeaderForwardedHost:
			if h, _, ok := normAuthorityHostHash(text); ok {
				p.xfhSet = true
				p.xfhHostHash = h
				if p.hostCount > 0 && p.firstHostHash != h {
					p.trust |= HTTPTrustHostAuthorityConflict
					p.trustConflictAlert = true
				}
			}
		case plans.TrustHeaderMethodOverride:
			if eqFoldTrimJSONKey(text, "trace") || eqFoldTrimJSONKey(text, "connect") {
				p.trust |= HTTPTrustMultiHeaderConflict
				p.trustConflictAlert = true
			} else if eqFoldTrimJSONKey(text, "delete") || eqFoldTrimJSONKey(text, "put") ||
				eqFoldTrimJSONKey(text, "patch") {
				p.methodOverrideMut = true
			}
		}
	}
}

func normalizeJSONKey(s string) (hash uint64, normLen uint16, flags uint16) {
	const (
		offset64 uint64 = 14695981039346656037
		prime64  uint64 = 1099511628211
	)
	m := len(s)
	// Fast path: 99.9% of JSON keys are clean printable ASCII without '\' or leading/trailing ws.
	if m > 0 && s[0] > 0x20 && s[0] < 0x7f && s[m-1] > 0x20 && s[m-1] < 0x7f {
		h := offset64
		fast := true
		for i := 0; i < m; i++ {
			c := s[i]
			if c <= 0x1f || c >= 0x7f || c == '\\' {
				fast = false
				break
			}
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			h ^= uint64(c)
			h *= prime64
		}
		if fast {
			if m > 65535 {
				m = 65535
			}
			return h, uint16(m), 0
		}
	}
	var escaped, padded bool
	i := 0
	for i < m {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			padded = true
			i++
			continue
		}
		if i+2 < m && ((c == 0xef && s[i+1] == 0xbb && s[i+2] == 0xbf) ||
			(c == 0xe2 && s[i+1] == 0x80 && s[i+2] >= 0x8b && s[i+2] <= 0x8f)) {
			padded = true
			i += 3
			continue
		}
		break
	}
	for m > i {
		c := s[m-1]
		if c <= 0x20 || c == 0x7f {
			padded = true
			m--
			continue
		}
		if m-3 >= i && ((s[m-3] == 0xef && s[m-2] == 0xbb && s[m-1] == 0xbf) ||
			(s[m-3] == 0xe2 && s[m-2] == 0x80 && s[m-1] >= 0x8b && s[m-1] <= 0x8f)) {
			padded = true
			m -= 3
			continue
		}
		break
	}
	h := offset64
	n := 0
	emit := func(b byte) {
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b == 0 || b <= 0x1f {
			padded = true
			return
		}
		h ^= uint64(b)
		h *= prime64
		n++
	}
	for i < m {
		c := s[i]
		if c == '\\' && i+1 < m {
			escaped = true
			nxt := s[i+1]
			if (nxt == 'u' || nxt == 'U') && i+5 < m && isHexChar(s[i+2]) && isHexChar(s[i+3]) && isHexChar(s[i+4]) && isHexChar(s[i+5]) {
				cp := (uint16(decodeHexNibble(s[i+2])) << 12) | (uint16(decodeHexNibble(s[i+3])) << 8) |
					(uint16(decodeHexNibble(s[i+4])) << 4) | uint16(decodeHexNibble(s[i+5]))
				if cp == 0 || cp == 0xfeff || (cp >= 0x200b && cp <= 0x200f) {
					padded = true
				} else if cp < 0x80 {
					emit(byte(cp))
				} else {
					emit(byte(cp >> 8))
					emit(byte(cp))
				}
				i += 6
				continue
			}
			emit(nxt)
			i += 2
			continue
		}
		emit(c)
		i++
	}
	if escaped {
		flags |= jsonKeyFlagEscaped
	}
	if padded {
		flags |= jsonKeyFlagPadded
	}
	if n > 65535 {
		n = 65535
	}
	return h, uint16(n), flags
}

func classifySensitiveJSONKey(s string) uint16 {
	var buf [32]byte
	n := 0
	i, m := 0, len(s)
	for i < m {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			i++
			continue
		}
		if i+2 < m && ((c == 0xef && s[i+1] == 0xbb && s[i+2] == 0xbf) ||
			(c == 0xe2 && s[i+1] == 0x80 && s[i+2] >= 0x8b && s[i+2] <= 0x8f)) {
			i += 3
			continue
		}
		break
	}
	for m > i {
		c := s[m-1]
		if c <= 0x20 || c == 0x7f {
			m--
			continue
		}
		if m-3 >= i && ((s[m-3] == 0xef && s[m-2] == 0xbb && s[m-1] == 0xbf) ||
			(s[m-3] == 0xe2 && s[m-2] == 0x80 && s[m-1] >= 0x8b && s[m-1] <= 0x8f)) {
			m -= 3
			continue
		}
		break
	}
	emit := func(b byte) {
		if b == 0 || b <= 0x1f {
			return
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if n < len(buf) {
			buf[n] = b
		}
		n++
	}
	for i < m {
		c := s[i]
		if c == '\\' && i+1 < m {
			nxt := s[i+1]
			if (nxt == 'u' || nxt == 'U') && i+5 < m && isHexChar(s[i+2]) && isHexChar(s[i+3]) && isHexChar(s[i+4]) && isHexChar(s[i+5]) {
				cp := (uint16(decodeHexNibble(s[i+2])) << 12) | (uint16(decodeHexNibble(s[i+3])) << 8) |
					(uint16(decodeHexNibble(s[i+4])) << 4) | uint16(decodeHexNibble(s[i+5]))
				if cp >= 0x20 && cp < 0x80 {
					emit(byte(cp))
				}
				i += 6
				continue
			}
			emit(nxt)
			i += 2
			continue
		}
		emit(c)
		i++
	}
	if n == 0 || n > len(buf) {
		return 0
	}
	switch string(buf[:n]) {
	case "role", "admin", "isadmin", "is_admin", "permission", "permissions", "privilege", "privileges",
		"scope", "sub", "alg", "typ", "exp", "aud", "iss", "auth", "verified", "group", "groups", "tier", "level", "bypass":
		return jsonKeyFlagSensitive | jsonKeyFlagAuth
	case "cmd", "command", "exec", "user", "username", "email", "account", "amount", "price",
		"status", "action", "token", "id", "uid", "userid", "user_id", "__proto__", "constructor", "prototype", "@type",
		"url", "redirect", "next", "target", "host", "password", "passwd", "secret", "key",
		"balance", "credit", "discount", "total", "qty", "quantity", "owner", "plan",
		"active", "enabled", "allow", "deny", "debug", "eval", "query", "filter", "where", "table", "file", "path":
		return jsonKeyFlagSensitive
	}
	return 0
}

func classifyMongoOperatorJSONKey(s string, nested bool) uint8 {
	var buf [20]byte
	n := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c == '\\' && i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') &&
			isHexChar(s[i+2]) && isHexChar(s[i+3]) && isHexChar(s[i+4]) && isHexChar(s[i+5]) {
			cp := (uint16(decodeHexNibble(s[i+2])) << 12) | (uint16(decodeHexNibble(s[i+3])) << 8) |
				(uint16(decodeHexNibble(s[i+4])) << 4) | uint16(decodeHexNibble(s[i+5]))
			if cp < 0x20 || cp >= 0x80 {
				return 0
			}
			c = byte(cp)
			i += 6
		} else {
			i++
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if n >= len(buf) {
			return 0
		}
		buf[n] = c
		n++
	}
	if n < 3 || buf[0] != '$' {
		return 0
	}
	switch string(buf[:n]) {
	case "$where", "$expr", "$function", "$accumulator":
		return 4
	case "$ne":
		if nested {
			return 1
		}
	case "$gt", "$gte", "$lt", "$lte", "$nin":
		if nested {
			return 2
		}
	case "$regex":
		if nested {
			return 3
		}
	}
	return 0
}

func isNonRFCJSONLiteral(s string) bool {
	if len(s) == 0 {
		return false
	}
	if s == "true" || s == "false" || s == "null" {
		return false
	}
	// Check strict RFC 8259 JSON number: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
	i, n := 0, len(s)
	if s[i] == '-' {
		i++
		if i >= n {
			return true
		}
	}
	if s[i] == '0' {
		i++
		if i < n && s[i] >= '0' && s[i] <= '9' {
			// Leading zero (octal/parser differential like 01, 00)
			return true
		}
		if i < n && (s[i] == 'x' || s[i] == 'X') {
			// Hex literal like 0x10
			return true
		}
	} else if s[i] >= '1' && s[i] <= '9' {
		for i < n && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	} else {
		// NaN, Infinity, +1, .5, undefined, True, False, None, etc.
		return true
	}
	if i < n && s[i] == '.' {
		i++
		if i >= n || s[i] < '0' || s[i] > '9' {
			return true
		}
		for i < n && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	if i < n && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < n && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if i >= n || s[i] < '0' || s[i] > '9' {
			return true
		}
		for i < n && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	return i != n
}

func (p *httpProtocolFacts) observeJSONField(part ragel.FlowPart, parent int, scopeID int32, scopeTag uint8, text string, slots *[64]jsonKeySlot) {
	p.jsonSeen = true
	switch part {
	case plans.FlowJSONName:
		p.jsonPendingCL = false
		p.jsonPendingTE = false
		p.jsonPendingNoSQLOp = 0
		p.jsonCurIdx = -1
		p.jsonDupIdx = -1
		if scopeTag == plans.JSONObjectScope {
			if !p.jsonRootScopeSet {
				p.jsonRootScope = scopeID
				p.jsonRootScopeSet = true
			}
			if len(text) >= 3 && len(text) <= 48 && (text[0] == '$' || text[0] == '\\') {
				switch classifyMongoOperatorJSONKey(text, scopeID != p.jsonRootScope) {
				case 4:
					p.jsonNoSQLOp = true
				case 1, 2, 3:
					p.jsonPendingNoSQLOp = classifyMongoOperatorJSONKey(text, scopeID != p.jsonRootScope)
					p.jsonPendingNoSQLScope = scopeID
				}
			}
		}
		if scopeTag == plans.JSONObjectScope && slots != nil && len(text) > 0 && len(text) <= 256 {
			h, nlen, kflags := normalizeJSONKey(text)
			found := -1
			for i := 0; i < p.jsonKeyCount; i++ {
				if slots[i].scopeID == scopeID && slots[i].normHash == h && slots[i].normLen == nlen {
					found = i
					break
				}
			}
			if found >= 0 {
				p.jsonDupIdx = found
				p.jsonDupScope = scopeID
				p.jsonDupFlags = kflags | slots[found].flags | classifySensitiveJSONKey(text)
				if p.jsonDupFlags&(jsonKeyFlagEscaped|jsonKeyFlagPadded) != 0 {
					p.jsonParserDiff = true
					if p.jsonDupFlags&jsonKeyFlagAuth != 0 {
						p.jsonAuthTamper = true
					}
				}
			} else if p.jsonKeyCount < len(slots) {
				idx := p.jsonKeyCount
				p.jsonKeyCount++
				slots[idx] = jsonKeySlot{
					scopeID:  scopeID,
					normHash: h,
					normLen:  nlen,
					flags:    kflags,
				}
				p.jsonCurIdx = idx
				p.jsonCurScope = scopeID
			}
		}
		if len(text) == 4 && eqFoldTrimJSONKey(text, "body") {
			p.jsonSawBody = true
		} else if len(text) == 7 && eqFoldTrimJSONKey(text, "headers") {
			p.jsonSawHeaders = true
			p.jsonHeadersParent = parent
			p.jsonTupleExpectCL = false
			p.jsonTupleExpectTE = false
		} else if len(text) >= 14 && len(text) <= 20 {
			if eqFoldTrimJSONKey(text, "content-length") {
				p.jsonPendingCL = true
				p.jsonPendingCLPar = parent
			} else if eqFoldTrimJSONKey(text, "transfer-encoding") {
				p.jsonPendingTE = true
				p.jsonPendingTEPar = parent
			}
		}
	case plans.FlowJSONString, plans.FlowJSONLiteral:
		if p.jsonPendingNoSQLOp != 0 {
			if scopeID == p.jsonPendingNoSQLScope {
				switch p.jsonPendingNoSQLOp {
				case 1: // $ne
					if len(text) == 0 || text == "null" || text == "true" || text == "false" ||
						text == "0" || text == "1" || text == "-1" || (part == plans.FlowJSONString && len(text) <= 4 && eqFoldTrimJSONKey(text, "none")) {
						p.jsonNoSQLOp = true
					}
				case 2: // $gt/$gte/$lt/$lte/$nin
					if len(text) == 0 || text == "null" {
						p.jsonNoSQLOp = true
					}
				case 3: // $regex
					if text == ".*" || text == ".+" || (len(text) >= 1 && text[0] == '^') {
						p.jsonNoSQLOp = true
					}
				}
			}
			p.jsonPendingNoSQLOp = 0
		}
		if part == plans.FlowJSONLiteral && scopeTag != 0 && isNonRFCJSONLiteral(text) {
			p.jsonParserDiff = true
		}
		if slots != nil {
			if p.jsonCurIdx >= 0 && scopeID == p.jsonCurScope {
				slots[p.jsonCurIdx].valHash = fnv1aString(text)
				slots[p.jsonCurIdx].valLen = int32(len(text))
				slots[p.jsonCurIdx].flags |= jsonKeyFlagHasVal
				p.jsonCurIdx = -1
			} else if p.jsonDupIdx >= 0 && scopeID == p.jsonDupScope {
				sl := &slots[p.jsonDupIdx]
				vh := fnv1aString(text)
				diffVal := sl.flags&jsonKeyFlagHasVal == 0 || vh != sl.valHash || int32(len(text)) != sl.valLen
				if diffVal && (p.jsonDupFlags&(jsonKeyFlagSensitive|jsonKeyFlagEscaped|jsonKeyFlagPadded) != 0 || p.jsonKeyCount <= 8) {
					p.jsonParserDiff = true
					if p.jsonDupFlags&jsonKeyFlagAuth != 0 {
						p.jsonAuthTamper = true
					}
				}
				p.jsonDupIdx = -1
			}
		}
		if p.jsonPendingCL && parent == p.jsonPendingCLPar {
			p.jsonPendingCL = false
			p.recordJSONCL(text)
		} else if p.jsonPendingTE && parent == p.jsonPendingTEPar {
			p.jsonPendingTE = false
			p.jsonHaveTE = true
			if p.jsonHaveCL {
				p.jsonSmuggle = true
			}
		} else if p.jsonSawHeaders && parent == p.jsonHeadersParent {
			if p.jsonTupleExpectCL {
				p.jsonTupleExpectCL = false
				p.recordJSONCL(text)
			} else if p.jsonTupleExpectTE {
				p.jsonTupleExpectTE = false
				p.jsonHaveTE = true
				if p.jsonHaveCL {
					p.jsonSmuggle = true
				}
			} else if part == plans.FlowJSONString && len(text) >= 14 && len(text) <= 20 {
				if eqFoldTrimJSONKey(text, "content-length") {
					p.jsonTupleExpectCL = true
				} else if eqFoldTrimJSONKey(text, "transfer-encoding") {
					p.jsonTupleExpectTE = true
				}
			}
		}
	case plans.FlowOpaque:
		if p.jsonSeen && len(text) >= 2 {
			if (text[0] == '/' && (text[1] == '*' || text[1] == '/')) || text[0] == '\'' {
				p.jsonParserDiff = true
			}
		}
	}
}

func (r *FieldResult) liveFacts() *ragel.FieldFacts {
	if r.factsRef != nil {
		return r.factsRef
	}
	return &r.Facts
}

func (p *httpProtocolFacts) observeBadHeaderLine(raw []byte) {
	if len(raw) == 0 {
		return
	}
	if raw[0] == ':' {
		if len(raw) >= 2 && (findByte(raw[1:], ':') > 0 || isASCIIAlphaByte(raw[1])) {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
		return
	}
	if raw[0] == ' ' || raw[0] == '\t' {
		var prev ragel.PropertyIdentity
		if len(p.lastHdrName) > 0 {
			prev = captureHeaders.Identify(unsafe.Slice(unsafe.StringData(p.lastHdrName), len(p.lastHdrName)))
		}
		h := requestExcerptPlan.Field(raw)
		if criticalRequestFold(prev, &h) {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
	}
}

func (p *httpProtocolFacts) observeTrailerName(raw []byte) {
	tk := trimASCIISpaceBytes(raw)
	if len(tk) == 0 {
		return
	}
	if plans.ForbiddenTrailerName(tk) {
		p.smuggling |= HTTPSmuggleTrailerFraming
		return
	}
	for ti := 0; ti < p.declaredTrCount; ti++ {
		if eqFoldASCII(tk, p.declaredTrailers[ti]) {
			return
		}
	}
	p.smuggling |= HTTPSmuggleTrailerFraming
}

func (p *httpProtocolFacts) observeChunkSurplus(raw []byte) {
	rem := trimASCIISpaceBytes(raw)
	if len(rem) > 0 && !sliceHasPrefixASCII(rem, "x-r") {
		p.smuggling |= HTTPSmuggleEmbeddedRequest
	}
}

func (p *httpProtocolFacts) observeHeaderName(propRole ragel.Role, propClass ragel.Class, text string, nameLen int) {
	p.request.headers++
	p.lastHdrName = text
	if p.seenHdrCount < len(p.seenHdrNames) && len(text) > 0 {
		p.seenHdrNames[p.seenHdrCount] = text
		p.seenHdrCount++
	}
	if len(text) > 0 && text[0] == ':' && isHTTP2PseudoHeaderName(text) {
		p.smuggling |= HTTPSmuggleTEObfuscated
	}
	if propRole == 0 {
		return
	}
	hasOWS := len(text) > 0 && (text[len(text)-1] == ' ' || text[len(text)-1] == '\t')
	switch propRole {
	case plans.HeaderContentLength:
		p.clCount++
		if nameLen != len("content-length") || hasOWS {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
		if p.clCount > 1 {
			p.smuggling |= HTTPSmuggleCLConflict
			p.framingConflict = true
		}
		if p.teCount > 0 {
			p.smuggling |= HTTPSmuggleCLTEDesync
			p.framingConflict = true
		}
	case plans.HeaderTransferEncoding:
		p.teCount++
		if nameLen != len("transfer-encoding") || hasOWS {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
		if p.teCount > 1 {
			p.smuggling |= HTTPSmuggleTEObfuscated
			p.framingConflict = true
		}
		if p.clCount > 0 {
			p.smuggling |= HTTPSmuggleCLTEDesync
			p.framingConflict = true
		}
	case plans.HeaderContentType:
		p.sawContentType = true
		p.ctCount++
		if hasOWS {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
	case plans.HeaderAuth:
		p.request.authorization = true
		p.authCount++
		if hasOWS {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
	case plans.HeaderProxyAuth, plans.HeaderForwardedAuth:
		p.request.authorization = true
		p.proxyAuthCount++
	case plans.HeaderAPIKey, plans.HeaderToken:
		p.request.authorization = true
	case plans.HeaderCookie:
		p.request.cookie = true
		p.cookieHdrCount++
		if hasOWS {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
	case plans.HeaderHost:
		if hasOWS {
			p.trust |= HTTPTrustHostAuthorityConflict
			p.trustConflictAlert = true
		}
	case plans.HeaderAcceptLanguage:
		p.request.language = true
	case plans.HeaderFetchMode, plans.HeaderBrowser:
		p.request.fetch = true
	case plans.HeaderSignature:
		p.request.signature = true
	case plans.HeaderRPC, plans.HeaderConnect:
		p.request.rpcMedia = true
	case plans.HeaderUserAgent:
		p.request.agent.present = true
	case plans.HeaderRoute:
		p.routeOverrideCount++
		p.trust |= HTTPTrustRouteOverride
		p.request.anomaly = max(p.request.anomaly, 0.75)
	case plans.HeaderFramingAlias:
		p.smuggling |= HTTPSmuggleTEObfuscated
		p.request.anomaly = max(p.request.anomaly, 0.85)
	case plans.HeaderAdmin, plans.HeaderPrincipal:
		p.request.path.admin = true
		p.request.anomaly = max(p.request.anomaly, 0.65)
	case plans.HeaderResponseOnly, plans.HeaderIPAlias:
		p.request.anomaly = max(p.request.anomaly, 0.70)
	case plans.HeaderTrust:
		kind := plans.TrustHeaderKind(propClass & plans.HeaderTrustKindMask)
		switch kind {
		case plans.TrustHeaderRouteOverride:
			p.routeOverrideCount++
			p.trust |= HTTPTrustRouteOverride
			p.request.anomaly = max(p.request.anomaly, 0.75)
		case plans.TrustHeaderForwardedHost:
			p.trust |= HTTPTrustHostAuthorityConflict
			p.request.anomaly = max(p.request.anomaly, 0.65)
		case plans.TrustHeaderMethodOverride:
			p.request.anomaly = max(p.request.anomaly, 0.55)
		case plans.TrustHeaderIPChain, plans.TrustHeaderSingleIP, plans.TrustHeaderBypassIP, plans.TrustHeaderForwarded7239:
			p.ipTrustCount++
			if p.ipTrustCount > 1 {
				p.trust |= HTTPTrustMultiHeaderConflict
			}
			p.request.anomaly = max(p.request.anomaly, 0.45)
		}
	}
}

func (p *httpProtocolFacts) observeRequest(res *FieldResult, vec *PVec2x, hasVec bool, text string, raw []byte, hdrName string, untrustedEdge bool) {
	id := res.Identity
	lf := res.liveFacts()
	prop := id.Property
	switch id.Part {
	case plans.FlowMethod:
		p.request.method = exactMethodClass(res.Exact)
		p.method = exactMethodName(res.Exact)
		if p.method != "" {
			p.observeMethodWire(p.method)
		} else {
			p.method = text
			p.observeMethodWire(text)
		}
	case plans.FlowProtocol:
		p.observeProtocolWire(text)
	case plans.FlowTarget:
		p.observeTargetWire(text, raw, &lf.Raw.Mask)
		n := lf.RawEnd - lf.RawStart
		if res.liveStats != nil && res.liveStats.Slashes > 0 {
			p.request.depth = min(8, res.liveStats.Slashes)
		} else if n > 0 {
			p.request.depth = 1
		}
		if hasVec && vec != nil {
			if vec[DimReconScannerSignal] >= 0.35 || vec[DimPrimPathTraversal] >= 0.35 {
				p.request.path.debugProbe = true
			}
			if vec[Dim2xSubAuthJWTTamper] >= 0.35 {
				p.request.path.authLogin = true
			}
			if vec[DimPrimWebShellCode] >= 0.35 {
				p.request.dynamicPath = true
			}
		}
	case plans.FlowHeaderName:
		p.observeHeaderName(prop.Role, prop.Class, text, lf.RawEnd-lf.RawStart)
	case plans.FlowHeaderValue:
		var boundaryDash, fwdPrefixDanger bool
		if prop.Role == plans.HeaderContentType || prop.Role == plans.HeaderForwardedPrefix {
			if pl, _ := httpPayloadActions(); pl != nil && res.liveAct.Available(ragel.TrackRaw) {
				if prop.Role == plans.HeaderContentType {
					boundaryDash = res.liveAct.Flag(ragel.TrackRaw, pl.flags.hdrBoundaryDashDash)
				} else {
					fwdPrefixDanger = res.liveAct.Flag(ragel.TrackRaw, pl.flags.hdrAdminPrefix) ||
						res.liveAct.Chain(ragel.TrackRaw, pl.ids.pathDotDotSingle).Unfenced > 0
				}
			}
		}
		p.observeHeaderValue(prop.Role, prop.Class, hdrName, text, raw, &lf.Raw.Mask, boundaryDash, fwdPrefixDanger, untrustedEdge)
		markHit := plans.HeaderAnomalyMarkHit(prop.Role, prop.ValueMask, lf.Raw.Mask)
		if markHit {
			p.request.anomaly = max(p.request.anomaly, 0.55)
		}
		if hasVec && vec != nil {
			risk := maxParamSlotAttack(vec)
			switch prop.Role {
			case plans.HeaderUserAgent:
				p.request.agent.present = true
				pl, _ := httpPayloadActions()
				hasUA := pl != nil && res.liveAct.Available(ragel.TrackRaw)
				switch {
				case (hasUA && res.liveAct.Flag(ragel.TrackRaw, pl.flags.uaScannerTool)) || vec[DimReconScannerSignal] >= 0.35 || risk >= 0.45:
					p.request.agent.scannerTool = true
				case hasUA && res.liveAct.Flag(ragel.TrackRaw, pl.flags.uaAICLIAgent):
					p.request.agent.aiOrCLIAgent = true
				case hasUA && res.liveAct.Flag(ragel.TrackRaw, pl.flags.uaSDKClient):
					p.request.agent.sdkClient = true
				case hasUA && res.liveAct.Flag(ragel.TrackRaw, pl.flags.uaMozilla5) && res.liveAct.Flag(ragel.TrackRaw, pl.flags.uaBrowserEngine):
					p.request.agent.mozilla5 = true
					p.request.agent.browserEngine = true
				}
			case plans.HeaderTrust, plans.HeaderRoute:
				if risk >= 0.35 || markHit {
					p.trust |= HTTPTrustSyntaxInjection
					p.request.anomaly = max(p.request.anomaly, 0.85)
				}
			case plans.HeaderHost:
				if markHit || vec[Dim2xSubURLAuthorityRisk] >= 0.90 ||
					vec[Dim2xSubCRLFHeaderSplit] >= 0.35 || vec[DimPrimSQLDML] >= 0.35 ||
					vec[DimPrimXSSTagDOM] >= 0.35 || vec[DimPrimCmdShellMeta] >= 0.35 ||
					vec[DimPrimTemplateExpr] >= 0.35 || vec[Dim2xSubJNDILookup] >= 0.35 ||
					vec[DimPrimPathTraversal] >= 0.35 || vec[DimPrimWebShellCode] >= 0.35 {
					p.trust |= HTTPTrustSyntaxInjection
					p.request.anomaly = max(p.request.anomaly, 0.85)
				}
			}
		}
	case plans.FlowQueryName:
		if lf.Raw.Mask[1]&(1<<('['-64)) != 0 || containsMIMEFoldASCII(raw, "%5b") {
			p.queryHasBracket = true
		}
	case plans.FlowQueryValue:
		p.queryValueCount++
		if eqFoldTrimJSONKey(hdrName, "_method") || eqFoldTrimJSONKey(hdrName, "method") {
			p.queryOverrideCount++
			if eqFoldTrimJSONKey(text, "delete") || eqFoldTrimJSONKey(text, "put") || eqFoldTrimJSONKey(text, "patch") {
				p.queryOverrideHit = true
			}
		}
	case plans.FlowCookieValue, plans.FlowCookieName:
		if res.HasItem && (id.Part == plans.FlowCookieValue || id.Bare) {
			if id.Bare {
				p.cookieFragments++
			} else {
				if res.Item.Duplicate {
					p.cookieDuplicates++
				}
				if res.Item.DuplicateUnknown {
					p.cookieNamesIncomplete = true
				}
				if res.Item.BadName || res.Item.Unbalanced {
					p.cookieAnomalies++
				}
			}
		}
	case plans.FlowFormName, plans.FlowFormValue, plans.FlowBody, plans.FlowOpaque:
		if id.Part == plans.FlowOpaque {
			switch lf.Role {
			case plans.BadHeaderLine:
				p.observeBadHeaderLine(raw)
				return
			case plans.TrailerName:
				p.observeTrailerName(raw)
				return
			case plans.TrailerValue:
				return
			case plans.ChunkSurplus:
				p.observeChunkSurplus(raw)
				return
			}
			p.sawOpaque = true
			if p.isMultipart && p.mpOpaqueEnd == 0 && len(raw) > 0 {
				p.mpOpaqueStart, p.mpOpaqueEnd = lf.RawStart, lf.RawEnd
			}
		}
		p.bodyBytes += int64(len(raw))
		if id.Part == plans.FlowFormValue || id.Part == plans.FlowBody {
			p.bodyValueCount++
		}
		if id.Part == plans.FlowFormName || id.Part == plans.FlowFormValue {
			p.structuredBody = true
		} else if len(raw) > 0 {
			if pl, _ := httpPayloadActions(); pl != nil && res.liveAct.Available(ragel.TrackRaw) {
				fl := &pl.flags
				if res.liveAct.Flag(ragel.TrackRaw, fl.bodyEmbeddedHTTP) {
					p.hasEmbeddedBodyReq = true
				}
				if p.teCount > 0 {
					if res.liveAct.Flag(ragel.TrackRaw, fl.bodyChunkZeroTerm) {
						p.bodyHasChunkZeroTerm = true
					}
					if res.liveAct.Flag(ragel.TrackRaw, fl.bodyChunkTrailer) {
						p.bodyHasChunkTrailer = true
					}
					if res.liveStats != nil && res.liveStats.RawTrim.FirstByte == '-' && res.liveAct.Flag(ragel.TrackRaw, fl.bodyMPDisp) {
						p.bodyHasMPDisp = true
					}
				}
				if p.method == "GET" && p.clCount == 0 && p.teCount == 0 && len(raw) <= 512 &&
					res.liveAct.Flag(ragel.TrackRaw, fl.bodyHeaderCand) && lf.Raw.Mask[0]&(1<<'\n') == 0 {
					p.bodyHasHeaderAfterBL = true
				}
			}
		}
		// Micro-chunked WAF split / chunk-extension evasion: a discontinuous
		// chunked entity field whose wire span carries >33% chunk-framing overhead.
		if p.teCount > 0 && id.Discontinuous && lf.Raw.Bytes > 0 {
			wireSpan := lf.RawEnd - lf.RawStart
			if wireSpan > lf.Raw.Bytes+max(16, lf.Raw.Bytes/3) {
				p.request.anomaly = max(p.request.anomaly, 0.78)
			}
		}
		// Unframed / boundary-mismatched multipart entity: Content-Type declared
		// multipart so the framing grammar entered unframed-multipart and emitted
		// a FlowOpaque body starting with '--' while zero parts matched,
		// alongside header-boundary CRLF splitting inside the opaque entity.
		if id.Part == plans.FlowOpaque && lf.Raw.Bytes > 0 && res.liveStats != nil && res.liveStats.RawTrim.FirstByte == '-' {
			p.opaqueDash = true
			if !p.request.upload && p.clCount == 0 && p.teCount == 0 &&
				hasVec && vec != nil && vec[Dim2xSubCRLFHeaderSplit] >= 0.50 {
				p.smuggling |= HTTPSmuggleTEObfuscated
			}
		}
	case plans.FlowPartHeader, plans.FlowPartData:
		p.structuredBody = true
		p.bodyBytes += int64(len(raw))
		p.request.upload = true
		p.request.bodyUpload = true
		pl, _ := httpPayloadActions()
		hasAct := pl != nil && res.liveAct.Available(ragel.TrackRaw)
		if id.Part == plans.FlowPartHeader {
			if hasAct {
				fl := &pl.flags
				if res.liveAct.Flag(ragel.TrackRaw, fl.partFnPrimaryScript) {
					p.curPartFnScript = true
				}
				if res.liveAct.Flag(ragel.TrackRaw, fl.partFnSafeExt) {
					p.curPartFnSafe = true
				}
			}
			if lf.Raw.Classes&plans.PartHeaderDisguise != 0 {
				p.curPartCTDisguise = true
			}
			if lf.Raw.Classes&plans.PartHeaderExec != 0 {
				p.curPartCTExec = true
			}
			if (p.curPartFnScript && (p.curPartCTDisguise || p.curPartCTExec)) ||
				(p.curPartFnSafe && p.curPartCTExec) {
				p.uploadBehavior = true
			}
		} else {
			execBody := lf.Raw.Classes&plans.PartBodyExecMagic != 0
			if !execBody && hasAct {
				fl := &pl.flags
				execBody = res.liveAct.Flag(ragel.TrackRaw, fl.phpOpenTag) ||
					res.liveAct.Flag(ragel.TrackRaw, fl.erbOpenTag) ||
					res.liveAct.Flag(ragel.TrackRaw, fl.hardXSS) ||
					res.liveAct.Chain(ragel.TrackRaw, pl.ids.webshellPHP).Unfenced > 0
			}
			if execBody && (p.curPartFnScript || p.curPartFnSafe || p.curPartCTDisguise || p.curPartCTExec) {
				p.uploadBehavior = true
			}
			p.curPartFnScript = false
			p.curPartFnSafe = false
			p.curPartCTDisguise = false
			p.curPartCTExec = false
		}
	case plans.FlowJSONName, plans.FlowJSONString, plans.FlowJSONLiteral:
		p.structuredBody = true
		p.bodyBytes += int64(len(raw))
		if id.Part == plans.FlowJSONString || id.Part == plans.FlowJSONLiteral {
			p.bodyValueCount++
		}
		if hasVec && vec != nil && vec[DimStructuredLike] >= 0.65 {
			p.request.bodyRPC = p.request.bodyRPC || p.request.rpcMedia
		}
	}
}

func (p *httpProtocolFacts) finalizeScreen(wireMessage bool) {
	if p.protoVersion == "HTTP/0.9" && p.hostCount > 0 {
		p.smuggling |= HTTPSmuggleTEObfuscated
	}
	if p.protoVersion == "HTTP/1.0" && p.teCount > 0 {
		p.smuggling |= HTTPSmuggleTEObfuscated
	}
	if p.method == "GET" && p.teCount > 0 && p.teChunked > 0 && p.clCount == 0 && p.bodyBytes == 0 {
		p.smuggling |= HTTPSmuggleTEObfuscated
	}
	if p.clCount > 0 && p.teHeaderChunked {
		p.smuggling |= HTTPSmuggleCLTEDesync
	}
	if p.teCount > 0 && eqFoldTrimJSONKey(p.teRawVal, "identity") && p.bodyHasChunkZeroTerm {
		p.smuggling |= HTTPSmuggleTEObfuscated
	}
	if p.teCount > 0 && p.teChunked > 0 && p.bodyHasMPDisp {
		p.smuggling |= HTTPSmuggleTEObfuscated
	}
	if p.teCount > 0 && p.teChunked > 0 && p.bodyHasChunkTrailer {
		p.smuggling |= HTTPSmuggleTrailerFraming
	}
	if p.bodyHasHeaderAfterBL {
		p.smuggling |= HTTPSmuggleTEObfuscated
	}
	if p.hasEmbeddedBodyReq && (p.teCount > 0 || (p.clCount == 0 && wireMessage) || (p.hasValidCL && !p.structuredBody && p.bodyBytes > p.firstCLVal)) {
		p.smuggling |= HTTPSmuggleEmbeddedRequest
	}
	if p.hasValidCL && p.teCount == 0 && !p.structuredBody && p.bodyBytes != p.firstCLVal {
		if p.trust&HTTPTrustRouteOverride != 0 {
			p.smuggling |= HTTPSmuggleCLConflict
		} else if p.firstCLVal > p.bodyBytes+20 && p.bodyBytes > 0 && p.bodyBytes <= 64 {
			p.smuggling |= HTTPSmuggleCLConflict
		}
	}
	if p.authCount > 1 {
		p.trust |= HTTPTrustMultiHeaderConflict
		p.trustConflictAlert = true
	}
	if p.cookieHdrCount > 1 && p.protoVersion != "HTTP/2" && p.protoVersion != "HTTP/2.0" &&
		(p.cookieDuplicates > 0 || p.cookieAnomalies > 0 || p.cookieNamesIncomplete) {
		p.trust |= HTTPTrustMultiHeaderConflict
		p.trustConflictAlert = true
	}
	if p.acceptCount >= 2 {
		var acc [4][]byte
		for i := 0; i < p.acceptCount; i++ {
			acc[i] = unsafe.Slice(unsafe.StringData(p.acceptVals[i]), len(p.acceptVals[i]))
		}
		if isContradictoryAcceptPair(acc[:p.acceptCount]) {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
	}
	for ti := 0; ti < p.declaredTrCount; ti++ {
		tk := p.declaredTrailers[ti]
		for si := 0; si < p.seenHdrCount; si++ {
			if eqFoldTrimJSONKey(tk, p.seenHdrNames[si]) {
				p.smuggling |= HTTPSmuggleTrailerFraming
				break
			}
		}
	}
	if len(p.upgradeVal) > 0 {
		uBytes := unsafe.Slice(unsafe.StringData(p.upgradeVal), len(p.upgradeVal))
		badUpgrade := p.upgradeHasComma
		switch {
		case badUpgrade:
		case eqFoldTrimJSONKey(p.upgradeVal, "websocket"):
			badUpgrade = p.method != "GET" || !p.hasWSVerHdr || p.wsVerVal != "13" ||
				!p.hasWSKeyHdr || len(p.wsKeyVal) != 24 || p.bodyBytes > 0
		case eqFoldTrimJSONKey(p.upgradeVal, "h2c"):
			var dbuf [256]byte
			h2b := unsafe.Slice(unsafe.StringData(p.h2SettingsVal), len(p.h2SettingsVal))
			cb := unsafe.Slice(unsafe.StringData(p.connVal), len(p.connVal))
			dec, ok := decodeB64URLStrict(h2b, dbuf[:])
			badUpgrade = p.method != "GET" || !p.hasH2SettingsHdr || !ok || len(dec) == 0 || len(dec)%6 != 0 ||
				!containsMIMEFoldASCII(cb, "http2-settings") || p.bodyBytes > 0
		case httpHasPrefixFold(uBytes, "tls/"), httpHasPrefixFold(uBytes, "http/2"):
			badUpgrade = true
		}
		if badUpgrade {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
	}
	if p.method == "POST" && p.bodyBytes == 0 && !p.queryHasBracket &&
		p.queryOverrideCount == 1 && p.queryOverrideHit &&
		len(p.reqPath) >= 5 && p.reqPath[:5] == "/api/" {
		p.smuggling |= HTTPSmuggleTEObfuscated
	}
}

func (p *httpProtocolFacts) observeResponse(res *FieldResult, vec *PVec2x, hasVec bool) {
	id := res.Identity
	prop := id.Property
	switch id.Part {
	case plans.FlowStatusCode:
		p.response.status = plans.StatusValue(res.Exact)
	case plans.FlowHeaderName, plans.FlowHeaderValue:
		switch prop.Role {
		case plans.HeaderChallenge:
			p.response.auth = responseChallenge
		case plans.HeaderLocation:
			p.response.auth = responseRedirect
		case plans.HeaderDisposition:
			p.response.export = true
			p.response.body.dump = true
		}
	case plans.FlowBody, plans.FlowOpaque:
		lf := res.liveFacts()
		n := lf.RawEnd - lf.RawStart
		p.response.length += n
		if n > 0 {
			p.response.body.present = true
		}
		if hasVec && vec != nil {
			if vec[DimStructuredLike] >= 0.55 {
				p.response.body.json = true
			}
			if vec[DimPrimXSSTagDOM] >= 0.40 {
				p.response.body.html = true
			}
			if vec[Dim2xSubSQLiTimeError] >= 0.45 || vec[DimPrimSQLDML] >= 0.55 {
				p.response.body.hits[0]++
			}
			if vec[Dim2xSubAuthJWTTamper] >= 0.50 || vec[DimPrimPathTraversal] >= 0.55 {
				p.response.body.hits[1]++
			}
			if vec[DimReconScannerSignal] >= 0.55 {
				p.response.body.hits[2]++
			}
			if vec[Dim2xSubCMDiUnix] >= 0.50 || vec[DimPrimCmdShellMeta] >= 0.60 {
				p.response.body.hits[3]++
			}
			if p.response.export || n >= 65536 {
				p.response.body.dump = true
			}
		}
	}
}

func droppedTransportHeaderRoles() []ragel.Role {
	return []ragel.Role{
		plans.HeaderContentLength, plans.HeaderContentEncoding,
		plans.HeaderContentType, plans.HeaderConnection, plans.HeaderAccept,
		plans.HeaderAcceptLanguage, plans.HeaderFetchMode, plans.HeaderBrowser,
		plans.HeaderParameter, plans.HeaderTE, plans.HeaderUpgrade,
		plans.HeaderWebSocketKey, plans.HeaderWebSocketVersion, plans.HeaderHTTP2Settings,
	}
}

func isDroppedTransportHeaderRole(role ragel.Role) bool {
	switch role {
	case plans.HeaderContentLength, plans.HeaderTransferEncoding, plans.HeaderContentEncoding,
		plans.HeaderContentType, plans.HeaderConnection, plans.HeaderAccept,
		plans.HeaderAcceptLanguage, plans.HeaderFetchMode, plans.HeaderBrowser,
		plans.HeaderParameter, plans.HeaderTE, plans.HeaderUpgrade,
		plans.HeaderWebSocketKey, plans.HeaderWebSocketVersion, plans.HeaderHTTP2Settings:
		return true
	default:
		return false
	}
}

// shouldAdmitHeaderValue selects security-relevant or attack-carrying HTTP
// header values for field ranking while avoiding benign transport framing
// headers (Content-Length, Connection, Accept-Encoding, etc.) when clean.
func shouldAdmitHeaderValue(prop ragel.PropertyIdentity, state FieldState, v *PVec2x) bool {
	if v != nil && maxParamSlotAttack(v) >= 0.15 {
		return true
	}
	if state == FieldConstant {
		return false
	}
	return !isDroppedTransportHeaderRole(prop.Role)
}

// isPureBinaryMediaPart reports whether a multipart FlowPartData payload starts
// with a verified binary media magic signature (PNG/JPEG/GIF/PDF/ZIP/RIFF/GZIP)
// and carries zero executable, polyglot, or injection attack signals from the
// single-pass StreamProgram.
func isPureBinaryMediaPart(res *FieldResult, v *PVec2x) bool {
	if res == nil || res.Identity.Part != plans.FlowPartData {
		return false
	}
	lf := res.liveFacts()
	if lf.Raw.Classes&plans.PartBodyMediaMagic == 0 || lf.Raw.Classes&plans.PartBodyExecMagic != 0 {
		return false
	}
	if res.liveAct.Available(ragel.TrackRaw) {
		pl, _ := httpPayloadActions()
		if pl != nil {
			fl := &pl.flags
			act := &res.liveAct
			if act.Flag(ragel.TrackRaw, fl.phpOpenTag) ||
				act.Flag(ragel.TrackRaw, fl.erbOpenTag) ||
				act.Flag(ragel.TrackRaw, fl.hardXSS) ||
				act.Flag(ragel.TrackRaw, fl.scalarProofHit) ||
				act.Flag(ragel.TrackRaw, fl.xxeActive) ||
				act.Flag(ragel.TrackRaw, fl.hardXXE) ||
				act.Flag(ragel.TrackRaw, fl.hardCmdUnix) ||
				act.Flag(ragel.TrackRaw, fl.hardCmdWin) ||
				act.Flag(ragel.TrackRaw, fl.hardSQLCore) ||
				act.Flag(ragel.TrackRaw, fl.sstiDoubleBraceGadget) ||
				act.Flag(ragel.TrackRaw, fl.sensFileAnyHit) ||
				act.Flag(ragel.TrackRaw, fl.highRiskFile) ||
				act.Flag(ragel.TrackRaw, fl.maskedSystemPath) {
				return false
			}
			id := &pl.ids
			if act.Chain(ragel.TrackRaw, id.webshellPHP).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.webshellExecIn).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.webshellExecBare).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.xssScriptOpen).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.xssEventAttr).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.cmdShellExec).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.cmdSubshell).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.xxeEntitySys).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.sqlUnionCore).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.jndiLookup).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.pathSensitiveFile).Hits != 0 {
				return false
			}
		}
	}
	if v != nil {
		if v[DimPrimWebShellCode] >= 0.25 || v[DimPrimXSSTagDOM] >= 0.25 ||
			v[DimPrimXSSEventProto] >= 0.25 || v[DimPrimSQLDML] >= 0.25 ||
			v[DimPrimSQLFunc] >= 0.25 || v[DimPrimCmdShellMeta] >= 0.25 ||
			v[DimPrimCmdBinOS] >= 0.25 || v[DimPrimPathTraversal] >= 0.25 ||
			v[DimPrimXXEEntity] >= 0.25 || v[DimPrimTemplateExpr] >= 0.25 ||
			v[DimPrimSSRFNetScheme] >= 0.25 || v[DimPrimDeserMagic] >= 0.25 {
			return false
		}
	}
	return true
}
