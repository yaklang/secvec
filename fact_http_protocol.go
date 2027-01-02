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
	jsonKeyFlagIsStr
)

type httpProtocolFacts struct {
	httpProtoScalars
	httpProtoJSON
	wire             httpWireIntegrityState
	wireDirty        bool
	acceptVals       [4]string
	seenHdrNames     [32]string
	declaredTrailers [8]string
}

type httpProtoScalars struct {
	request               httpRequestEvidence
	response              httpResponseEvidence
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
	seenHdrCount          int
	declaredTrCount       int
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
	uploadTupleBeh        int32
	uploadTupleLoc        ParamLocation
	queryUpload           httpUploadTuple
	formUpload            httpUploadTuple
	jsonUpload            httpUploadTuple
}

type httpProtoJSON struct {
	jsonPendingUpload      uint8 // 1=filename, 2=content_type, 3=body
	jsonPendingUploadScope int32
	jsonSeen               bool
	jsonSawHeaders         bool
	jsonSawBody            bool
	jsonPendingCL          bool
	jsonPendingTE          bool
	jsonTupleExpectCL      bool
	jsonTupleExpectTE      bool
	jsonHaveCL             bool
	jsonHaveTE             bool
	jsonSmuggle            bool
	jsonMethodSmuggle      bool
	jsonParserDiff         bool
	jsonAuthTamper         bool
	jsonNoSQLOp            bool
	jsonDeser              bool
	jsonHPP                bool
	jsonPendingMethod      bool
	jsonPendingTypeKey     uint8 // 1=@type/type, 2=$type
	jsonPendingAlg         bool
	jsonPendingKid         bool
	jsonSawAlgNone         bool
	jsonSawJWTPayload      bool
	jsonPendingKeyScope    int32
	jsonRootScope          int32
	jsonRootScopeSet       bool
	jsonPendingNoSQLOp     uint8 // 1=$ne, 2=$gt/$gte/$lt/$lte/$nin, 3=$regex
	jsonPendingNoSQLScope  int32
	jsonHeadersParent      int
	jsonPendingCLPar       int
	jsonPendingTEPar       int
	jsonFirstCL            int64
	jsonKeyBloom           uint64
	jsonKeyCount           int
	jsonCurIdx             int
	jsonCurScope           int32
	jsonDupIdx             int
	jsonDupScope           int32
	jsonDupFlags           uint16
	jsonDupActive          bool
	jsonMaxDepth           uint8
	jsonSchemaAnyOneAll    uint8
	jsonSchemaRefs         uint8
	jsonSchemaDefs         uint8
	jsonSchemaProps        uint8
	jsonSchemaTypes        uint8
	jsonSchemaFlags        uint8 // 1=$id, 2=components
	jsonProtoDepth         uint8
	jsonConstructorDepth   uint8
	jsonPendingSensKey     bool
	jsonPendingSensScope   int32
	jsonPendingAny         bool
	jsonArrAuthKey         string
	jsonArrAuthVal         string
	jsonArrAuthDepth       uint8
	jsonArrAuthHasVal      bool
}

func (p *httpProtocolFacts) reset() {
	if p.acceptCount > 0 {
		clear(p.acceptVals[:p.acceptCount])
	}
	if p.seenHdrCount > 0 {
		clear(p.seenHdrNames[:p.seenHdrCount])
	}
	if p.declaredTrCount > 0 {
		clear(p.declaredTrailers[:p.declaredTrCount])
	}
	if p.jsonSeen {
		p.httpProtoJSON = httpProtoJSON{}
	}
	if p.wireDirty {
		p.wire = httpWireIntegrityState{}
		p.wireDirty = false
	} else {
		p.wire.reqPath = nil
		p.wire.reqMethod = ""
	}
	p.httpProtoScalars = httpProtoScalars{}
}

type httpUploadTuple struct {
	fn      string
	ct      string
	body    string
	scope   int32
	hasFn   bool
	hasCT   bool
	hasBody bool
}

type httpParamConflictLedger struct {
	order       morpheme.IndexOrder
	names       [morpheme.MaxSymbolSlots]string
	firstSlot   [morpheme.MaxSymbolSlots]int
	foldBloom   uint64
	count       int
	replacement int
	setting     uint8
	settingAt   int
	orderDirty  bool
	decOff      int
	decBuf      [1024]byte
	phpCanon    [16]string
	phpOrig     [16]string
	phpSlot     [16]int
	phpCount    int
}

func foldBloomBits(s string) uint64 {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c |= 0x20
		}
		h ^= uint64(c)
		h *= 1099511628211
	}
	return (uint64(1) << (h & 63)) | (uint64(1) << ((h >> 6) & 63))
}

func isPlainIdentKeyMask(s string, m *[4]uint64) bool {
	if len(s) == 0 || len(s) > 255 || len(s) > morpheme.MaxVerifySpanBytes || m == nil {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_') {
		return false
	}
	const (
		plainKeyM0 = (uint64(0x3ff) << '0') | (uint64(1) << '-')
		plainKeyM1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (uint64(1) << ('_' - 64))
	)
	return m[0]&^plainKeyM0 == 0 && m[1]&^plainKeyM1 == 0 && m[2]|m[3] == 0
}

func hppPairConflict(root, a, b []byte, caseDiff bool) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	if string(a) == string(b) {
		return false
	}
	if hppAuthorityConflict(root, a, b) {
		return true
	}
	if hasToken(a, "%00") || hasToken(b, "%00") || findByte(a, 0) >= 0 || findByte(b, 0) >= 0 {
		return true
	}
	if caseDiff && (eqFoldASCII(root, "id") || eqFoldASCII(root, "uid") || eqFoldASCII(root, "user_id") || eqFoldASCII(root, "account_id")) {
		return true
	}
	if (eqFoldASCII(root, "user_id") || eqFoldASCII(root, "account_id") || eqFoldASCII(root, "account")) &&
		isDigitsOnly(a) && isDigitsOnly(b) {
		return true
	}
	if eqFoldASCII(root, "user") &&
		((isSuperuserPrincipal(a) && !isHighRoleVal(b)) || (isSuperuserPrincipal(b) && !isHighRoleVal(a))) {
		return true
	}
	if eqFoldASCII(root, "id") || eqFoldASCII(root, "ids") {
		aPriv := eqFoldASCII(a, "admin") || eqFoldASCII(a, "superuser") || eqFoldASCII(a, "root")
		bPriv := eqFoldASCII(b, "admin") || eqFoldASCII(b, "superuser") || eqFoldASCII(b, "root")
		if (aPriv && isDigitsOrCommaDigits(b)) || (bPriv && isDigitsOrCommaDigits(a)) {
			return true
		}
	}
	return false
}

var (
	protoLitChunked   = ragel.CompileFoldedLiteral("chunked")
	protoLitXAdmin    = ragel.CompileFoldedLiteral("x-admin")
	protoLitXAuth     = ragel.CompileFoldedLiteral("x-auth")
	protoLitXFwd      = ragel.CompileFoldedLiteral("x-forwarded")
	protoLitMultipart = ragel.CompileFoldedLiteral("multipart/")
	protoLitLoopback  = ragel.CompileFoldedLiteral("127.0.0.1")
	protoLitLocalhost = ragel.CompileFoldedLiteral("localhost")
	protoLitPct5B     = ragel.CompileFoldedLiteral("%5b")
	protoLitDotDot    = ragel.CompileFoldedLiteral("..")
	protoLitEtc       = ragel.CompileFoldedLiteral("/etc/")
	protoLitProc      = ragel.CompileFoldedLiteral("/proc/")
	protoLitProto     = ragel.CompileFoldedLiteral("__proto__")
)

func hppSingleValConflict(root, val []byte) bool {
	return hppSingleValConflictMasked(root, val, nil)
}

func hppSingleValConflictMasked(root, val []byte, valMask *[4]uint64) bool {
	if len(val) == 0 || len(val) > 256 {
		return false
	}
	var hasPct bool
	if valMask != nil {
		hasPct = maskHas(valMask, '%')
	} else {
		hasPct = findByte(val, '%') >= 0
	}
	// 1. Single comma-joined authority value: role=user,admin / price=100,1 / role=user%2cadmin
	var decBuf [256]byte
	uv := val
	if hasPct {
		uv = urlUnquoteLoose(val, true, decBuf[:0])
	}
	if cidx := findByte(uv, ','); cidx > 0 && findByte(uv[cidx+1:], ',') < 0 {
		if hppAuthorityConflict(root, uv[:cidx], uv[cidx+1:]) {
			return true
		}
	}
	// 2. Semicolon-embedded HPP inside query/form value: role=user;role=admin / id=1;id=admin
	if (valMask == nil || maskHas(valMask, ';')) && (valMask == nil || maskHas(valMask, '=')) {
		if semi := findByte(val, ';'); semi > 0 && findByte(val[semi+1:], '=') > 0 &&
			findByte(val, ' ') < 0 && findByte(val, '<') < 0 && findByte(val, '"') < 0 && findByte(val, '\'') < 0 {
			v0 := val[:semi]
			rem := val[semi+1:]
			for len(rem) > 0 {
				seg, tail, more := takeOperand(rem, ';')
				if eq := findByte(seg, '='); eq > 0 {
					k2, v2 := seg[:eq], seg[eq+1:]
					if eqFoldASCII(k2, string(root)) && string(v0) != string(v2) {
						return true
					}
				}
				if !more {
					break
				}
				rem = tail
			}
		}
	}
	// 3. Percent-encoded '&'/';' embedded HPP: role=user%26role=admin / role=user%2526role=admin
	if hasPct && !sliceHasPrefixASCII(val, "http%3a") && !sliceHasPrefixASCII(val, "https%3a") &&
		!sliceHasPrefixASCII(val, "http://") && !sliceHasPrefixASCII(val, "https://") {
		var dec2Buf [256]byte
		u2 := uv
		if findByte(uv, '%') >= 0 {
			u2 = urlUnquoteLoose(uv, true, dec2Buf[:0])
		}
		for pass := 0; pass < 2; pass++ {
			dv := uv
			if pass == 1 {
				if string(u2) == string(uv) {
					break
				}
				dv = u2
			}
			for _, sep := range [...]byte{'&', ';'} {
				if sp := findByte(dv, sep); sp > 0 && findByte(dv[sp+1:], '=') > 0 {
					innerK, _, _ := takeOperand(dv[sp+1:], '=')
					if len(innerK) > 0 && eqFoldASCII(innerK, string(root)) {
						return true
					}
				}
			}
		}
	}
	return false
}

func (a *httpParamConflictLedger) reset() {
	if a.orderDirty {
		a.order = morpheme.IndexOrder{}
		a.orderDirty = false
	}
	if a.count > 0 || a.replacement != 0 || a.settingAt != 0 || a.decOff != 0 || a.phpCount > 0 || a.foldBloom != 0 {
		a.count = 0
		a.foldBloom = 0
		a.replacement = 0
		a.setting = 0
		a.settingAt = 0
		a.decOff = 0
		a.phpCount = 0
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
	if a.count >= 4 {
		a.foldBloom |= foldBloomBits(s)
	}
	a.count++
	if a.count == 4 {
		a.seedFoldBloom()
	}
	return uint8(a.count)
}

func (a *httpParamConflictLedger) seedFoldBloom() {
	var b uint64
	for k := 0; k < a.count; k++ {
		b |= foldBloomBits(a.names[k])
	}
	a.foldBloom = b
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
	if a.count >= 4 {
		a.foldBloom |= foldBloomBits(s)
	}
	a.count++
	if a.count == 4 {
		a.seedFoldBloom()
	}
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
			if hppPairConflict(rb, fb, vb, true) {
				a.setting, a.settingAt = uint8(k+1), slotIdx+1
				return
			}
		}
	}
}

func (a *httpParamConflictLedger) checkPHPKeyCollision(decName, val string, slotIdx int, slots []httpParamRef) bool {
	if a.setting != 0 || a.replacement != 0 || len(decName) == 0 || len(decName) > 33 {
		return false
	}
	hasDotOrSpace := false
	for j := 0; j < len(decName); j++ {
		c := decName[j]
		if c == '.' || c == ' ' {
			hasDotOrSpace = true
		} else if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	if !hasDotOrSpace {
		for j := 0; j < a.phpCount; j++ {
			if a.phpCanon[j] == decName && a.phpOrig[j] != decName {
				first := a.phpSlot[j]
				if first >= 0 && first != slotIdx && first < len(slots) && slots[first].value != val {
					a.replacement = slotIdx + 1
					return true
				}
			}
		}
		return false
	}
	var cbuf [33]byte
	start := 0
	for start < len(decName) && decName[start] == ' ' {
		start++
	}
	end := len(decName)
	for end > start && decName[end-1] == ' ' {
		end--
	}
	n := 0
	for j := start; j < end && n < len(cbuf); j++ {
		c := decName[j]
		if c == ' ' || c == '.' {
			c = '_'
		}
		cbuf[n] = c
		n++
	}
	if n == 0 {
		return false
	}
	canon := cbuf[:n]
	// Also strip trailing dots/spaces (e.g. "role." or "id " -> "role" / "id").
	trimmedEnd := end
	for trimmedEnd > start && (decName[trimmedEnd-1] == '.' || decName[trimmedEnd-1] == ' ') {
		trimmedEnd--
	}
	trimCanon := decName[start:trimmedEnd]
	for k := 0; k < a.count; k++ {
		prev := a.names[k]
		if prev == decName {
			continue
		}
		if prev == string(canon) || (len(trimCanon) > 0 && prev == trimCanon) {
			first := a.firstSlot[k]
			if first >= 0 && first != slotIdx && first < len(slots) && slots[first].value != val {
				a.replacement = slotIdx + 1
				return true
			}
		}
	}
	for j := 0; j < a.phpCount; j++ {
		if a.phpOrig[j] != decName && (a.phpCanon[j] == string(canon) || (len(trimCanon) > 0 && a.phpCanon[j] == trimCanon)) {
			first := a.phpSlot[j]
			if first >= 0 && first != slotIdx && first < len(slots) && slots[first].value != val {
				a.replacement = slotIdx + 1
				return true
			}
		}
	}
	// Record canonicalized PHP/whitespace/trailing-dot key so a later plain key catches the collision too.
	if a.phpCount < len(a.phpCanon) && len(trimCanon) > 0 {
		a.phpCanon[a.phpCount] = trimCanon
		a.phpOrig[a.phpCount] = decName
		a.phpSlot[a.phpCount] = slotIdx
		a.phpCount++
	}
	if a.phpCount < len(a.phpCanon) && string(canon) != trimCanon && len(canon) <= len(a.decBuf)-a.decOff {
		off := a.decOff
		copy(a.decBuf[off:off+len(canon)], canon)
		a.decOff = off + len(canon)
		a.phpCanon[a.phpCount] = unsafe.String(&a.decBuf[off], len(canon))
		a.phpOrig[a.phpCount] = decName
		a.phpSlot[a.phpCount] = slotIdx
		a.phpCount++
	}
	return false
}

func hppInjectedSiblingKey(injKey, val string) bool {
	if len(injKey) == 0 || len(injKey) > 32 || len(val) == 0 || len(val) > 64 {
		return false
	}
	kb := unsafe.Slice(unsafe.StringData(injKey), len(injKey))
	vb := unsafe.Slice(unsafe.StringData(val), len(val))
	return hppAuthorityConflict(kb, []byte("user"), vb) ||
		hppAuthorityConflict(kb, []byte("false"), vb) ||
		hppAuthorityConflict(kb, []byte("100"), vb) ||
		hppAuthorityConflict(kb, []byte("get"), vb)
}

func (a *httpParamConflictLedger) record(name string, val string, slotIdx int, slots []httpParamRef) {
	a.recordMode(name, val, nil, false, slotIdx, slots, false)
}

func (a *httpParamConflictLedger) recordMasked(name string, val string, valMask *[4]uint64, keyPlain bool, slotIdx int, slots []httpParamRef) {
	a.recordMode(name, val, valMask, keyPlain, slotIdx, slots, false)
}

func (a *httpParamConflictLedger) recordCookie(name string, val string, slotIdx int, slots []httpParamRef) {
	a.recordMode(name, val, nil, false, slotIdx, slots, true)
}

func (a *httpParamConflictLedger) recordCookieMasked(name string, val string, keyPlain bool, slotIdx int, slots []httpParamRef) {
	a.recordMode(name, val, nil, keyPlain, slotIdx, slots, true)
}

func (a *httpParamConflictLedger) recordMode(name string, val string, valMask *[4]uint64, keyPlain bool, slotIdx int, slots []httpParamRef, cookieOnly bool) {
	if len(name) == 0 || len(name) > 255 || len(val) == 0 || len(val) > morpheme.MaxVerifySpanBytes {
		return
	}
	var i int
	var root string
	if keyPlain {
		if !cookieOnly && a.phpCount > 0 && a.setting == 0 && a.replacement == 0 && len(name) <= 33 {
			for j := 0; j < a.phpCount; j++ {
				if a.phpCanon[j] == name && a.phpOrig[j] != name {
					first := a.phpSlot[j]
					if first >= 0 && first != slotIdx && first < len(slots) && slots[first].value != val {
						a.replacement = slotIdx + 1
						return
					}
				}
			}
		}
		i = len(name)
		root = name
	} else {
		if !cookieOnly && (findStringByte(name, '%') >= 0 || findStringByte(name, '+') >= 0) && len(name) <= len(a.decBuf)-a.decOff {
			start := a.decOff
			dn := 0
			for j := 0; j < len(name) && start+dn < len(a.decBuf); j++ {
				if name[j] == '%' && j+2 < len(name) && isHexChar(name[j+1]) && isHexChar(name[j+2]) {
					a.decBuf[start+dn] = (decodeHexNibble(name[j+1]) << 4) | decodeHexNibble(name[j+2])
					dn++
					j += 2
					continue
				}
				if name[j] == '+' {
					a.decBuf[start+dn] = ' '
					dn++
					continue
				}
				a.decBuf[start+dn] = name[j]
				dn++
			}
			if dn > 0 {
				a.decOff = start + dn
				name = unsafe.String(&a.decBuf[start], dn)
				hasAmp := findStringByte(name, '&') >= 0
				hasEq := findStringByte(name, '=') >= 0
				if (hasAmp || hasEq) && dn+1+len(val) <= 512 {
					var pair [512]byte
					copy(pair[:], name)
					pair[dn] = '='
					copy(pair[dn+1:], val)
					pb := pair[:dn+1+len(val)]
					pm := computeBytePresenceMask(pb)
					if p := hppScalarTokens(nil, pb, &pm, unknownScalarFacts); p.family == ClassHPP {
						a.replacement = slotIdx + 1
						return
					}
					if hasAmp {
						lastAmp := -1
						for k := dn - 1; k >= 0; k-- {
							if name[k] == '&' {
								lastAmp = k
								break
							}
						}
						if lastAmp >= 0 && lastAmp+1 < dn {
							injKey := name[lastAmp+1:]
							if len(injKey) <= 32 && hppInjectedSiblingKey(injKey, val) {
								a.replacement = slotIdx + 1
								return
							}
						}
					}
				}
			}
		}
		if !cookieOnly && a.checkPHPKeyCollision(name, val, slotIdx, slots) {
			return
		}
		// Strip leading spaces for PHP key canonicalization after collision check
		for len(name) > 0 && name[0] == ' ' {
			name = name[1:]
		}
		if len(name) == 0 {
			return
		}
		if !((name[0] >= 'a' && name[0] <= 'z') || (name[0] >= 'A' && name[0] <= 'Z') || name[0] == '_') {
			return
		}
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
		root = name[:i]
	}
	if !cookieOnly && a.replacement == 0 && a.setting == 0 {
		maySingle := valMask == nil
		if !maySingle {
			if valMask[0]&((uint64(1)<<',')|(uint64(1)<<';')) != 0 {
				maySingle = true
			} else if valMask[0]&(uint64(1)<<'%') != 0 {
				// Percent-encoded ',', '&', ';', or double-encoded '%' require
				// %2c, %26, %3b, or %25 respectively (containerPlan decodes %XX only).
				maySingle = (maskHas(valMask, '2') && (maskHas(valMask, '5') || maskHas(valMask, '6') || maskLetter(valMask, 'c'))) ||
					(maskHas(valMask, '3') && maskLetter(valMask, 'b')) ||
					maskHas(valMask, '&')
			}
		}
		if maySingle {
			rb := unsafe.Slice(unsafe.StringData(root), len(root))
			vb := unsafe.Slice(unsafe.StringData(val), len(val))
			if hppSingleValConflictMasked(rb, vb, valMask) {
				a.replacement = slotIdx + 1
				return
			}
		}
	}
	if i == len(name) && !a.orderDirty {
		if a.count == 0 {
			a.names[0] = root
			a.firstSlot[0] = slotIdx
			a.count = 1
			return
		}
		var fbits uint64
		if a.count >= 4 {
			fbits = foldBloomBits(root)
			if a.foldBloom&fbits != fbits {
				if a.count < len(a.names) {
					a.names[a.count] = root
					a.firstSlot[a.count] = slotIdx
					a.count++
					a.foldBloom |= fbits
				}
				return
			}
		}
		nLen := len(root)
		r0 := root[0] | 0x20
		hasFold := false
		for k := 0; k < a.count; k++ {
			prev := a.names[k]
			if len(prev) != nLen || (prev[0]|0x20) != r0 {
				continue
			}
			if prev == root {
				if a.setting == 0 {
					first := a.firstSlot[k]
					if first >= 0 && first != slotIdx && first < len(slots) {
						rb := unsafe.Slice(unsafe.StringData(root), nLen)
						fv := slots[first].value
						fb := unsafe.Slice(unsafe.StringData(fv), len(fv))
						vb := unsafe.Slice(unsafe.StringData(val), len(val))
						if hppPairConflict(rb, fb, vb, false) {
							a.setting, a.settingAt = uint8(k+1), slotIdx+1
						}
					}
				}
				return
			}
			if a.setting == 0 && !hasFold && eqFoldASCII(unsafe.Slice(unsafe.StringData(root), nLen), prev) {
				hasFold = true
			}
		}
		if a.count == len(a.names) {
			return
		}
		a.names[a.count] = root
		a.firstSlot[a.count] = slotIdx
		if a.count >= 4 {
			a.foldBloom |= fbits
		}
		a.count++
		if a.count == 4 {
			a.seedFoldBloom()
		}
		if hasFold {
			// Check case-folded duplicate authority conflicts (e.g. Role=user&role=admin).
			a.checkFoldAuthorityConflict(root, root, val, slotIdx, slots)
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
	if depth > 0 && a.replacement == 0 && a.setting == 0 {
		idx := int(owner - 1)
		if a.firstSlot[idx] < 0 {
			a.firstSlot[idx] = slotIdx
		} else if first := a.firstSlot[idx]; first != slotIdx && first < len(slots) {
			rb := unsafe.Slice(unsafe.StringData(root), len(root))
			fv := slots[first].value
			fb := unsafe.Slice(unsafe.StringData(fv), len(fv))
			vb := unsafe.Slice(unsafe.StringData(val), len(val))
			if hppPairConflict(rb, fb, vb, false) {
				a.replacement = slotIdx + 1
			}
		}
	}
	if ok && depth == 0 && a.setting == 0 {
		if first, known := a.order.FirstScalar(owner); known && first != slotIdx && first < len(slots) {
			rb := unsafe.Slice(unsafe.StringData(root), len(root))
			fv := slots[first].value
			fb := unsafe.Slice(unsafe.StringData(fv), len(fv))
			vb := unsafe.Slice(unsafe.StringData(val), len(val))
			if hppPairConflict(rb, fb, vb, false) {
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

func hasPrefixFoldString(s, pfx string) bool {
	if len(s) < len(pfx) {
		return false
	}
	for k := 0; k < len(pfx); k++ {
		c := s[k]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != pfx[k] {
			return false
		}
	}
	return true
}

// isDottedProtoPollutionKey matches dotted or bracketed prototype-pollution
// JSON object keys (e.g. "__proto__.isAdmin", "__proto__[role]",
// "constructor.prototype.isAdmin", "constructor[prototype][role]").
func isDottedProtoPollutionKey(s string) bool {
	i, j := 0, len(s)
	for i < j && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	for j > i && (s[j-1] == ' ' || s[j-1] == '\t') {
		j--
	}
	s = s[i:j]
	if len(s) > 10 && (hasPrefixFoldString(s, "__proto__.") || hasPrefixFoldString(s, "__proto__[")) {
		return true
	}
	if len(s) > 22 && (hasPrefixFoldString(s, "constructor.prototype.") || hasPrefixFoldString(s, "constructor[prototype][")) {
		return true
	}
	return false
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
			// Every PathWireAnomaly / PathSeparator / PathWirePercent / PathPrivilege
			// pattern requires '%' or ';'. Benign static/API paths with '.' only skip
			// the automaton completely in O(1).
			if mask[0]&((1<<'%')|(1<<';')) != 0 {
				lo, _ := vecplan.WirePathAlertMask().MatchesMasked(pathBytes, mask)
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
			}
			// O(1) sound gate for pathNormalizationProofMasked(pathBytes, true, mask):
			// skips ordinary `/static/app.js`, `/assets/logo.png`, `/api/v1.0/users` with 0 scans.
			if p.pathNormBeh == 0 && len(pathBytes) >= 4 && len(pathBytes) <= 512 && pathBytes[0] == '/' {
				last := pathBytes[len(pathBytes)-1]
				needNorm := mask[0]&((0xffffffff&^(1<<'\t'))|(1<<'%')|(1<<';')) != 0 ||
					pathBytes[1] == '/' || pathBytes[1] == '\\' || pathBytes[1] == '.' ||
					last == '.' || last == ' ' || last == '\t' ||
					(len(pathBytes) >= 9 && pathBytes[len(pathBytes)-3] == '.' &&
						(sliceHasSuffixASCII(pathBytes[:len(pathBytes)-3], ".php") ||
							sliceHasSuffixASCII(pathBytes[:len(pathBytes)-3], ".phtml") ||
							sliceHasSuffixASCII(pathBytes[:len(pathBytes)-3], ".cgi"))) ||
					(len(pathBytes) >= 10 && (last == '/' || (last|0x20) == 's') &&
						(sliceHasSuffixASCII(pathBytes, "/.htaccess") || sliceHasSuffixASCII(pathBytes, "/.htaccess/")))
				if needNorm {
					if np := pathNormalizationProofMasked(pathBytes, true, mask); np.family != "" {
						p.pathNormBeh = scalarBehCode(np.family)
					}
				}
			}
			// Every filenamePath match accepted here requires PathUploadContext
			// ("upload"/"uploads" or "files"+...+"tmp"). Gate with O(1) letter mask
			// before invoking extensionTails / artifactPath on benign static assets.
			if p.pathNormBeh == 0 && maskHas(mask, '.') && len(pathBytes) >= 10 &&
				(p.method == "GET" || p.method == "HEAD" || p.method == "POST") {
				low1 := mask[1] | ((mask[1] & 0x07fffffe) << 32)
				const uploadDirLetters = (uint64(1) << ('u' - 64)) | (uint64(1) << ('p' - 64)) | (uint64(1) << ('l' - 64)) |
					(uint64(1) << ('o' - 64)) | (uint64(1) << ('a' - 64)) | (uint64(1) << ('d' - 64))
				const filesTmpLetters = (uint64(1) << ('f' - 64)) | (uint64(1) << ('i' - 64)) | (uint64(1) << ('l' - 64)) |
					(uint64(1) << ('e' - 64)) | (uint64(1) << ('s' - 64)) | (uint64(1) << ('t' - 64)) |
					(uint64(1) << ('m' - 64)) | (uint64(1) << ('p' - 64))
				if (low1&uploadDirLetters == uploadDirLetters) || (low1&filesTmpLetters == filesTmpLetters) {
					if hintLo, _ := vecplan.UploadDirHintMask().MatchesMasked(pathBytes, mask); hintLo != 0 {
						if up := filenamePath(pathBytes, false, mask); up.family != "" &&
							!(p.method == "POST" && up.chain == "uploaded_script_path") &&
							(up.chain == "uploaded_script_path" || hasUploadDirSegment(pathBytes)) {
							p.pathNormBeh = scalarBehCode(up.family)
						}
					}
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
		if (rawMask == nil || (maskLetter(rawMask, 'c') && maskLetter(rawMask, 'k'))) && protoLitChunked.Index(raw) >= 0 {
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
			(rawMask == nil || (maskHas(rawMask, '-') && maskLetter(rawMask, 'x'))) &&
			(protoLitXAdmin.Index(raw) >= 0 || protoLitXAuth.Index(raw) >= 0 || protoLitXFwd.Index(raw) >= 0) {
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
		if len(raw) >= 10 &&
			(rawMask == nil || (maskHas(rawMask, '/') && maskLetter(rawMask, 'm') && maskLetter(rawMask, 'u') && maskLetter(rawMask, 'r'))) &&
			protoLitMultipart.Index(raw) >= 0 {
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
	case plans.HeaderForwardedPrefix, plans.HeaderRoute:
		t := trimASCIISpaceBytes(raw)
		if fwdPrefixDanger || sliceHasPrefixASCII(t, "/admin") || sliceHasPrefixASCII(t, "/internal") {
			p.trust |= HTTPTrustRouteOverride
			p.trustConflictAlert = true
		}
	case plans.HeaderRequestedWith:
		if rawMask != nil && rawMask[0]&(1<<';') != 0 {
			p.trust |= HTTPTrustSyntaxInjection
		}
	case plans.HeaderIPAlias:
		if ((rawMask == nil || (maskHas(rawMask, '.') && maskHas(rawMask, '1') && maskHas(rawMask, '2') && maskHas(rawMask, '7') && maskHas(rawMask, '0'))) && protoLitLoopback.Index(raw) >= 0) ||
			((rawMask == nil || (maskLetter(rawMask, 'l') && maskLetter(rawMask, 'h') && maskLetter(rawMask, 's'))) && protoLitLocalhost.Index(raw) >= 0) {
			p.trust |= HTTPTrustLoopbackSpoof
			p.trustConflictAlert = true
		}
	case plans.HeaderResponseOnly:
		if len(trimASCIISpaceBytes(raw)) > 0 {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
	case plans.HeaderHost:
		p.hostCount++
		p.wireDirty = true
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
		p.wireDirty = true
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
				} else if fb := foldConfusableRune16(cp); fb != 0 {
					emit(fb)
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
		if c >= 0x80 {
			if fb, step := foldConfusableUTF8(s[i:m]); fb != 0 {
				escaped = true
				emit(fb)
				i += step
				continue
			}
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

func foldConfusableRune16(cp uint16) byte {
	if cp >= 0xff01 && cp <= 0xff5e {
		return byte(cp - 0xff01 + 0x21)
	}
	switch cp {
	case 0x0430, 0x0410, 0x03b1, 0x0391: // Cyrillic/Greek a/A
		return 'a'
	case 0x0435, 0x0415, 0x03b5, 0x0395: // e/E
		return 'e'
	case 0x043e, 0x041e, 0x03bf, 0x039f: // o/O
		return 'o'
	case 0x0440, 0x0420, 0x03c1, 0x03a1: // p/P
		return 'p'
	case 0x0441, 0x0421: // c/C
		return 'c'
	case 0x0445, 0x0425, 0x03c7, 0x03a7: // x/X
		return 'x'
	case 0x0456, 0x0406, 0x03b9, 0x0399: // i/I
		return 'i'
	case 0x0443, 0x0423: // y/Y
		return 'y'
	case 0x043a, 0x041a, 0x03ba, 0x039a: // k/K
		return 'k'
	case 0x043c, 0x041c, 0x039c: // m/M
		return 'm'
	case 0x0442, 0x0422, 0x03a4: // t/T
		return 't'
	case 0x043d, 0x041d, 0x0397: // h/H
		return 'h'
	case 0x0432, 0x0412, 0x0392: // b/B
		return 'b'
	case 0x0455, 0x0405: // s/S
		return 's'
	}
	return 0
}

func foldConfusableUTF8(s string) (byte, int) {
	if len(s) >= 2 && s[0] >= 0xc0 && s[0] < 0xe0 && s[1] >= 0x80 && s[1] < 0xc0 {
		cp := (uint16(s[0]&0x1f) << 6) | uint16(s[1]&0x3f)
		if b := foldConfusableRune16(cp); b != 0 {
			return b, 2
		}
	} else if len(s) >= 3 && s[0] >= 0xe0 && s[0] < 0xf0 && s[1] >= 0x80 && s[1] < 0xc0 && s[2] >= 0x80 && s[2] < 0xc0 {
		cp := (uint16(s[0]&0x0f) << 12) | (uint16(s[1]&0x3f) << 6) | uint16(s[2]&0x3f)
		if b := foldConfusableRune16(cp); b != 0 {
			return b, 3
		}
	}
	return 0, 0
}

func hasJSONControlOrLineSep(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 && c != '\t' && c != '\r' && c != '\n' {
			return true
		}
		if c == '\\' && i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') &&
			isHexChar(s[i+2]) && isHexChar(s[i+3]) && isHexChar(s[i+4]) && isHexChar(s[i+5]) {
			cp := (uint16(decodeHexNibble(s[i+2])) << 12) | (uint16(decodeHexNibble(s[i+3])) << 8) |
				(uint16(decodeHexNibble(s[i+4])) << 4) | uint16(decodeHexNibble(s[i+5]))
			if cp <= 0x0001 || cp == 0x2028 || cp == 0x2029 {
				return true
			}
			i += 5
		}
	}
	return false
}

func classifySensitiveJSONKeyASCII(s string) uint16 {
	switch s {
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

func classifySensitiveJSONKeyFast(s string, kflags uint16, rawMask *[4]uint64) uint16 {
	if kflags == 0 {
		m := len(s)
		if m < 2 || m > 11 {
			return 0
		}
		if rawMask != nil && rawMask[1]&(uint64(0x3ffffff)<<1) == 0 {
			return classifySensitiveJSONKeyASCII(s)
		}
		var buf [12]byte
		hasUpper := false
		for i := 0; i < m; i++ {
			c := s[i]
			if c >= 'A' && c <= 'Z' {
				hasUpper = true
				c += 'a' - 'A'
			}
			buf[i] = c
		}
		if !hasUpper {
			return classifySensitiveJSONKeyASCII(s)
		}
		return classifySensitiveJSONKeyASCII(string(buf[:m]))
	}
	return classifySensitiveJSONKey(s)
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
		expStart := i
		for expStart < n && s[expStart] == '0' {
			expStart++
		}
		expVal := 0
		expDigits := 0
		for i < n && s[i] >= '0' && s[i] <= '9' {
			if i >= expStart {
				expDigits++
				if expDigits <= 4 {
					expVal = expVal*10 + int(s[i]-'0')
				}
			}
			i++
		}
		if expDigits >= 4 || expVal >= 309 {
			return true
		}
	}
	return i != n
}

func (p *httpProtocolFacts) observeJSONField(part ragel.FlowPart, parent int, scopeID int32, scopeTag, scopeDepth uint8, text string, rawMask *[4]uint64, slots *[64]jsonKeySlot) {
	p.jsonSeen = true
	if scopeDepth > p.jsonMaxDepth {
		p.jsonMaxDepth = scopeDepth
	}
	if scopeDepth >= 24 {
		p.jsonParserDiff = true
	}
	switch part {
	case plans.FlowJSONName:
		if len(text) >= 1024 {
			p.jsonParserDiff = true
		}
		if p.jsonDupActive && p.jsonDupIdx >= 0 && slots != nil && scopeID != p.jsonDupScope {
			if p.jsonDupFlags&(jsonKeyFlagSensitive|jsonKeyFlagEscaped|jsonKeyFlagPadded) != 0 || p.jsonKeyCount <= 8 {
				p.jsonParserDiff = true
				if p.jsonDupFlags&jsonKeyFlagAuth != 0 {
					p.jsonAuthTamper = true
				}
			}
		}
		if p.jsonProtoDepth != 0 {
			if scopeDepth > p.jsonProtoDepth {
				p.jsonDeser = true
			} else if scopeDepth <= p.jsonProtoDepth {
				p.jsonProtoDepth = 0
			}
		}
		if p.jsonConstructorDepth != 0 && scopeDepth <= p.jsonConstructorDepth {
			p.jsonConstructorDepth = 0
		}
		if p.jsonArrAuthDepth != 0 && scopeDepth <= p.jsonArrAuthDepth {
			p.jsonArrAuthDepth = 0
			p.jsonArrAuthHasVal = false
		}
		if p.jsonPendingAny {
			p.jsonPendingCL = false
			p.jsonPendingTE = false
			p.jsonPendingMethod = false
			p.jsonPendingTypeKey = 0
			p.jsonPendingAlg = false
			p.jsonPendingKid = false
			p.jsonPendingNoSQLOp = 0
			p.jsonPendingUpload = 0
			p.jsonPendingSensKey = false
			p.jsonPendingAny = false
		}
		p.jsonCurIdx = -1
		p.jsonDupIdx = -1
		p.jsonDupActive = false
		if scopeTag == plans.JSONObjectScope && !p.jsonRootScopeSet {
			p.jsonRootScope = scopeID
			p.jsonRootScopeSet = true
		}

		// Fast single-pass path for clean ASCII JSON keys (99.9% of traffic):
		// computes lowercase FNV-1a hash + lowercase key view in one pass, then
		// dispatches all object-key rules with one string switch (0 allocs).
		m := len(text)
		var lowBuf [32]byte
		fastKey := m > 0 && m <= 256 && text[0] > 0x20 && text[0] < 0x7f && text[m-1] > 0x20 && text[m-1] < 0x7f
		var fastHash uint64 = 14695981039346656037
		hasUpper := false
		if fastKey {
			const prime64 uint64 = 1099511628211
			if m <= len(lowBuf) {
				for i := 0; i < m; i++ {
					c := text[i]
					if c <= 0x1f || c >= 0x7f || c == '\\' {
						fastKey = false
						break
					}
					if c >= 'A' && c <= 'Z' {
						hasUpper = true
						c += 'a' - 'A'
					}
					lowBuf[i] = c
					fastHash ^= uint64(c)
					fastHash *= prime64
				}
			} else {
				for i := 0; i < m; i++ {
					c := text[i]
					if c <= 0x1f || c >= 0x7f || c == '\\' {
						fastKey = false
						break
					}
					if c >= 'A' && c <= 'Z' {
						hasUpper = true
						c += 'a' - 'A'
					}
					fastHash ^= uint64(c)
					fastHash *= prime64
				}
			}
		}

		if fastKey {
			lk := text
			if hasUpper && m <= len(lowBuf) {
				lk = unsafe.String(&lowBuf[0], m)
			}
			if scopeTag == plans.JSONObjectScope {
				if m <= len(lowBuf) {
					switch lk {
					// Schema bomb keys (exact-case checked for camelCase variants)
					case "anyof":
						if text == "anyOf" && p.jsonSchemaAnyOneAll < 255 {
							p.jsonSchemaAnyOneAll++
						}
					case "oneof":
						if text == "oneOf" && p.jsonSchemaAnyOneAll < 255 {
							p.jsonSchemaAnyOneAll++
						}
					case "allof":
						if text == "allOf" && p.jsonSchemaAnyOneAll < 255 {
							p.jsonSchemaAnyOneAll++
						}
					case "$ref":
						if text == "$ref" && p.jsonSchemaRefs < 255 {
							p.jsonSchemaRefs++
						}
					case "$defs", "definitions":
						if (text == "$defs" || text == "definitions") && p.jsonSchemaDefs < 255 {
							p.jsonSchemaDefs++
						}
					case "properties":
						if text == "properties" && p.jsonSchemaProps < 255 {
							p.jsonSchemaProps++
						}
					case "type":
						if text == "type" && p.jsonSchemaTypes < 255 {
							p.jsonSchemaTypes++
						}
					case "$id":
						if text == "$id" {
							p.jsonSchemaFlags |= 1
						}
					case "components":
						if text == "components" {
							p.jsonSchemaFlags |= 2
						}
					// Proto pollution
					case "__proto__":
						p.jsonProtoDepth = scopeDepth
					case "constructor":
						p.jsonConstructorDepth = scopeDepth
					case "prototype":
						if p.jsonConstructorDepth != 0 && scopeDepth > p.jsonConstructorDepth {
							p.jsonProtoDepth = scopeDepth
						}
					// Upload tuple keys
					case "filename", "file", "file_name", "upload_file":
						p.jsonPendingUpload, p.jsonPendingUploadScope = 1, scopeID
						p.jsonPendingAny = true
					case "content_type", "contenttype", "content-type", "mime", "mime_type", "mimetype":
						p.jsonPendingUpload, p.jsonPendingUploadScope = 2, scopeID
						p.jsonPendingAny = true
					case "content", "data":
						p.jsonPendingUpload, p.jsonPendingUploadScope = 3, scopeID
						p.jsonPendingAny = true
					case "body":
						p.jsonPendingUpload, p.jsonPendingUploadScope = 3, scopeID
						p.jsonPendingAny = true
						p.jsonSawBody = true
					// Deser / polymorphic type keys
					case "@type", "__type", "@class", "_class", "__class__", "classname", "class_name", "typename", "type_name":
						p.jsonPendingTypeKey = 1
						p.jsonPendingKeyScope = scopeID
						p.jsonPendingAny = true
					case "$type", "$class":
						p.jsonPendingTypeKey = 2
						p.jsonPendingKeyScope = scopeID
						p.jsonPendingAny = true
					case "py/object", "py/reduce", "py/newobj", "__reduce__", "__reduce_ex__":
						p.jsonDeser = true
					// Method override & JWT keys
					case "_method", "http_method", "x-http-method-override":
						p.jsonPendingMethod = true
						p.jsonPendingKeyScope = scopeID
						p.jsonPendingAny = true
					case "alg":
						p.jsonPendingAlg = true
						p.jsonPendingKeyScope = scopeID
						p.jsonPendingAny = true
					case "kid":
						p.jsonPendingKid = true
						p.jsonPendingKeyScope = scopeID
						p.jsonPendingAny = true
					case "payload", "claims":
						p.jsonSawJWTPayload = true
						if p.jsonSawAlgNone {
							p.jsonAuthTamper = true
						}
					// Embedded HTTP envelope keys
					case "headers":
						p.jsonSawHeaders = true
						p.jsonHeadersParent = parent
						p.jsonTupleExpectCL = false
						p.jsonTupleExpectTE = false
					case "content-length":
						p.jsonPendingCL = true
						p.jsonPendingCLPar = parent
						p.jsonPendingAny = true
					case "transfer-encoding":
						p.jsonPendingTE = true
						p.jsonPendingTEPar = parent
						p.jsonPendingAny = true
					// MongoDB operator keys
					case "$where", "$expr", "$function", "$accumulator":
						p.jsonNoSQLOp = true
					case "$ne":
						if scopeID != p.jsonRootScope {
							p.jsonPendingNoSQLOp = 1
							p.jsonPendingNoSQLScope = scopeID
							p.jsonPendingAny = true
						}
					case "$gt", "$gte", "$lt", "$lte", "$nin":
						if scopeID != p.jsonRootScope {
							p.jsonPendingNoSQLOp = 2
							p.jsonPendingNoSQLScope = scopeID
							p.jsonPendingAny = true
						}
					case "$regex":
						if scopeID != p.jsonRootScope {
							p.jsonPendingNoSQLOp = 3
							p.jsonPendingNoSQLScope = scopeID
							p.jsonPendingAny = true
						}
					}
				}
				if m > 10 && m <= 96 && (text[0] == '_' || text[0] == 'c' || text[0] == 'C') &&
					(rawMask == nil || maskHas(rawMask, '.') || maskHas(rawMask, '[')) &&
					isDottedProtoPollutionKey(text) {
					p.jsonDeser = true
				}
				if slots != nil {
					var sens uint16
					if m >= 2 && m <= 11 {
						sens = classifySensitiveJSONKeyASCII(lk)
					}
					if sens != 0 {
						p.jsonPendingSensKey = true
						p.jsonPendingSensScope = scopeID
						p.jsonPendingAny = true
						if sens&jsonKeyFlagAuth != 0 {
							p.jsonArrAuthKey = text
							p.jsonArrAuthDepth = scopeDepth
							p.jsonArrAuthHasVal = false
						}
					}
					nlen := uint16(m)
					bloomBit := uint64(1) << (uint(fastHash^(uint64(scopeID)*0x9e3779b97f4a7c15)) & 63)
					found := -1
					if p.jsonKeyBloom&bloomBit != 0 {
						for i := 0; i < p.jsonKeyCount; i++ {
							if slots[i].scopeID == scopeID && slots[i].normHash == fastHash && slots[i].normLen == nlen {
								found = i
								break
							}
						}
					}
					if found >= 0 {
						p.jsonDupIdx = found
						p.jsonDupScope = scopeID
						p.jsonDupFlags = slots[found].flags | sens
						p.jsonDupActive = true
						if p.jsonDupFlags&(jsonKeyFlagEscaped|jsonKeyFlagPadded) != 0 {
							p.jsonParserDiff = true
							if p.jsonDupFlags&jsonKeyFlagAuth != 0 {
								p.jsonAuthTamper = true
							}
						}
					} else if p.jsonKeyCount < len(slots) {
						idx := p.jsonKeyCount
						p.jsonKeyCount++
						p.jsonKeyBloom |= bloomBit
						slots[idx] = jsonKeySlot{
							scopeID:  scopeID,
							normHash: fastHash,
							normLen:  nlen,
							flags:    0,
						}
						p.jsonCurIdx = idx
						p.jsonCurScope = scopeID
					}
				}
			} else if m <= len(lowBuf) {
				switch lk {
				case "body":
					p.jsonSawBody = true
				case "headers":
					p.jsonSawHeaders = true
					p.jsonHeadersParent = parent
					p.jsonTupleExpectCL = false
					p.jsonTupleExpectTE = false
				case "content-length":
					p.jsonPendingCL = true
					p.jsonPendingCLPar = parent
					p.jsonPendingAny = true
				case "transfer-encoding":
					p.jsonPendingTE = true
					p.jsonPendingTEPar = parent
					p.jsonPendingAny = true
				}
			}
			return
		}

		// Slow path: padded, escaped, non-ASCII, empty, or >256B keys.
		if scopeTag == plans.JSONObjectScope && len(text) >= 4 && len(text) <= 96 {
			switch text[0] {
			case '_', 'c', 'C', 'p', 'P', ' ', '\t':
				switch {
				case eqFoldTrimJSONKey(text, "__proto__"):
					p.jsonProtoDepth = scopeDepth
				case eqFoldTrimJSONKey(text, "constructor"):
					p.jsonConstructorDepth = scopeDepth
				case p.jsonConstructorDepth != 0 && scopeDepth > p.jsonConstructorDepth && eqFoldTrimJSONKey(text, "prototype"):
					p.jsonProtoDepth = scopeDepth
				case isDottedProtoPollutionKey(text):
					p.jsonDeser = true
				}
			}
		}
		if scopeTag == plans.JSONObjectScope && len(text) >= 4 && len(text) <= 16 {
			switch text[0] | 32 {
			case 'f', 'u', 'c', 'm', 'b', 'd':
				switch {
				case isUploadFilenameKey(text):
					p.jsonPendingUpload, p.jsonPendingUploadScope = 1, scopeID
					p.jsonPendingAny = true
				case isUploadContentTypeKey(text):
					p.jsonPendingUpload, p.jsonPendingUploadScope = 2, scopeID
					p.jsonPendingAny = true
				case isUploadBodyKey(text):
					p.jsonPendingUpload, p.jsonPendingUploadScope = 3, scopeID
					p.jsonPendingAny = true
				}
			}
		}
		if scopeTag == plans.JSONObjectScope && len(text) >= 3 && len(text) <= 48 && (text[0] == '$' || text[0] == '\\') {
			if op := classifyMongoOperatorJSONKey(text, scopeID != p.jsonRootScope); op == 4 {
				p.jsonNoSQLOp = true
			} else if op != 0 {
				p.jsonPendingNoSQLOp = op
				p.jsonPendingNoSQLScope = scopeID
				p.jsonPendingAny = true
			}
		}
		if scopeTag == plans.JSONObjectScope && len(text) >= 3 && len(text) <= 32 {
			switch text {
			case "anyOf", "oneOf", "allOf":
				if p.jsonSchemaAnyOneAll < 255 {
					p.jsonSchemaAnyOneAll++
				}
			case "$ref":
				if p.jsonSchemaRefs < 255 {
					p.jsonSchemaRefs++
				}
			case "$defs", "definitions":
				if p.jsonSchemaDefs < 255 {
					p.jsonSchemaDefs++
				}
			case "properties":
				if p.jsonSchemaProps < 255 {
					p.jsonSchemaProps++
				}
			case "type":
				if p.jsonSchemaTypes < 255 {
					p.jsonSchemaTypes++
				}
			case "$id":
				p.jsonSchemaFlags |= 1
			case "components":
				p.jsonSchemaFlags |= 2
			}
			switch text[0] {
			case '@', '_', 'c', 'C', 't', 'T', '$', 'p', 'P', 'h', 'H', 'x', 'X', 'a', 'A', 'k', 'K', ' ', '\t':
				switch {
				case eqFoldTrimJSONKey(text, "@type") || eqFoldTrimJSONKey(text, "__type") ||
					eqFoldTrimJSONKey(text, "@class") || eqFoldTrimJSONKey(text, "_class") ||
					eqFoldTrimJSONKey(text, "__class__") ||
					eqFoldTrimJSONKey(text, "classname") || eqFoldTrimJSONKey(text, "class_name") ||
					eqFoldTrimJSONKey(text, "typename") || eqFoldTrimJSONKey(text, "type_name"):
					p.jsonPendingTypeKey = 1
					p.jsonPendingKeyScope = scopeID
					p.jsonPendingAny = true
				case eqFoldTrimJSONKey(text, "$type") || eqFoldTrimJSONKey(text, "$class"):
					p.jsonPendingTypeKey = 2
					p.jsonPendingKeyScope = scopeID
					p.jsonPendingAny = true
				case eqFoldTrimJSONKey(text, "py/object") || eqFoldTrimJSONKey(text, "py/reduce") ||
					eqFoldTrimJSONKey(text, "py/newobj") || eqFoldTrimJSONKey(text, "__reduce__") ||
					eqFoldTrimJSONKey(text, "__reduce_ex__"):
					p.jsonDeser = true
				case eqFoldTrimJSONKey(text, "_method") || eqFoldTrimJSONKey(text, "http_method") || eqFoldTrimJSONKey(text, "x-http-method-override"):
					p.jsonPendingMethod = true
					p.jsonPendingKeyScope = scopeID
					p.jsonPendingAny = true
				case eqFoldTrimJSONKey(text, "alg"):
					p.jsonPendingAlg = true
					p.jsonPendingKeyScope = scopeID
					p.jsonPendingAny = true
				case eqFoldTrimJSONKey(text, "kid"):
					p.jsonPendingKid = true
					p.jsonPendingKeyScope = scopeID
					p.jsonPendingAny = true
				case eqFoldTrimJSONKey(text, "payload") || eqFoldTrimJSONKey(text, "claims"):
					p.jsonSawJWTPayload = true
					if p.jsonSawAlgNone {
						p.jsonAuthTamper = true
					}
				}
			}
		}
		if scopeTag == plans.JSONObjectScope && slots != nil && len(text) > 0 && len(text) <= 256 {
			const badJSONCtrl0 = (uint64(1)<<32 - 1) &^ (1<<'\t' | 1<<'\n' | 1<<'\r')
			if (rawMask == nil || rawMask[0]&badJSONCtrl0 != 0 || rawMask[1]&(1<<('\\'-64)) != 0) && hasJSONControlOrLineSep(text) {
				p.jsonParserDiff = true
			}
			h, nlen, kflags := normalizeJSONKey(text)
			sens := classifySensitiveJSONKeyFast(text, kflags, rawMask)
			if sens != 0 {
				p.jsonPendingSensKey = true
				p.jsonPendingSensScope = scopeID
				p.jsonPendingAny = true
				if sens&jsonKeyFlagAuth != 0 {
					p.jsonArrAuthKey = text
					p.jsonArrAuthDepth = scopeDepth
					p.jsonArrAuthHasVal = false
				}
			}
			if kflags&jsonKeyFlagEscaped != 0 && sens != 0 {
				p.jsonParserDiff = true
				if sens&jsonKeyFlagAuth != 0 {
					p.jsonAuthTamper = true
				}
			}
			bloomBit := uint64(1) << (uint(h^(uint64(scopeID)*0x9e3779b97f4a7c15)) & 63)
			found := -1
			if p.jsonKeyBloom&bloomBit != 0 {
				for i := 0; i < p.jsonKeyCount; i++ {
					if slots[i].scopeID == scopeID && slots[i].normHash == h && slots[i].normLen == nlen {
						found = i
						break
					}
				}
			}
			if found >= 0 {
				p.jsonDupIdx = found
				p.jsonDupScope = scopeID
				p.jsonDupFlags = kflags | slots[found].flags | sens
				p.jsonDupActive = true
				if p.jsonDupFlags&(jsonKeyFlagEscaped|jsonKeyFlagPadded) != 0 {
					p.jsonParserDiff = true
					if p.jsonDupFlags&jsonKeyFlagAuth != 0 {
						p.jsonAuthTamper = true
					}
				}
			} else if p.jsonKeyCount < len(slots) {
				idx := p.jsonKeyCount
				p.jsonKeyCount++
				p.jsonKeyBloom |= bloomBit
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
		if len(text) == 4 && (text[0]|32 == 'b' || text[0] <= ' ') && eqFoldTrimJSONKey(text, "body") {
			p.jsonSawBody = true
		} else if len(text) == 7 && (text[0]|32 == 'h' || text[0] <= ' ') && eqFoldTrimJSONKey(text, "headers") {
			p.jsonSawHeaders = true
			p.jsonHeadersParent = parent
			p.jsonTupleExpectCL = false
			p.jsonTupleExpectTE = false
		} else if len(text) >= 14 && len(text) <= 20 && (text[0]|32 == 'c' || text[0]|32 == 't' || text[0] <= ' ') {
			if eqFoldTrimJSONKey(text, "content-length") {
				p.jsonPendingCL = true
				p.jsonPendingCLPar = parent
				p.jsonPendingAny = true
			} else if eqFoldTrimJSONKey(text, "transfer-encoding") {
				p.jsonPendingTE = true
				p.jsonPendingTEPar = parent
				p.jsonPendingAny = true
			}
		}
	case plans.FlowJSONString, plans.FlowJSONLiteral:
		if p.jsonPendingAny {
			if p.jsonPendingTypeKey != 0 {
				if scopeID == p.jsonPendingKeyScope && part == plans.FlowJSONString &&
					matchJSONDeserValueMasked(text, p.jsonPendingTypeKey == 2, rawMask) {
					p.jsonDeser = true
				}
				p.jsonPendingTypeKey = 0
			} else if part == plans.FlowJSONString && !p.jsonDeser && scopeTag == plans.JSONArrayScope &&
				(rawMask == nil || rawMask[0]&(1<<'.'|1<<':') != 0) && matchJSONDeserValueMasked(text, true, rawMask) {
				p.jsonDeser = true
			}
			if p.jsonPendingUpload != 0 {
				if scopeID == p.jsonPendingUploadScope && part == plans.FlowJSONString && len(text) > 0 && len(text) <= 512 {
					u := &p.jsonUpload
					if !u.hasFn && !u.hasCT && !u.hasBody {
						u.scope = scopeID
					}
					if u.scope == scopeID {
						switch p.jsonPendingUpload {
						case 1:
							if !u.hasFn {
								u.fn, u.hasFn = text, true
							}
						case 2:
							if !u.hasCT {
								u.ct, u.hasCT = text, true
							}
						case 3:
							if !u.hasBody {
								u.body, u.hasBody = text, true
							}
						}
					}
				}
				p.jsonPendingUpload = 0
			}
			if p.jsonPendingMethod {
				if scopeID == p.jsonPendingKeyScope && eqFoldTrimJSONKey(text, "delete") {
					p.jsonMethodSmuggle = true
				}
				p.jsonPendingMethod = false
			}
			if p.jsonPendingAlg {
				if scopeID == p.jsonPendingKeyScope && eqFoldTrimJSONKey(text, "none") {
					p.jsonSawAlgNone = true
					if p.jsonSawJWTPayload {
						p.jsonAuthTamper = true
					}
				}
				p.jsonPendingAlg = false
			}
			if p.jsonPendingKid {
				if scopeID == p.jsonPendingKeyScope && part == plans.FlowJSONString && len(text) >= 4 {
					tb := unsafe.Slice(unsafe.StringData(text), len(text))
					if ((rawMask == nil || maskHas(rawMask, '.')) && protoLitDotDot.Index(tb) >= 0) ||
						((rawMask == nil || maskHas(rawMask, '/')) && (protoLitEtc.Index(tb) >= 0 || protoLitProc.Index(tb) >= 0)) ||
						((rawMask == nil || maskHas(rawMask, '_')) && protoLitProto.Index(tb) >= 0) {
						p.jsonAuthTamper = true
					}
				}
				p.jsonPendingKid = false
			}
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
			if p.jsonPendingSensKey {
				const badJSONCtrl0 = (uint64(1)<<32 - 1) &^ (1<<'\t' | 1<<'\n' | 1<<'\r')
				if scopeID == p.jsonPendingSensScope && part == plans.FlowJSONString &&
					(rawMask == nil || rawMask[0]&badJSONCtrl0 != 0 || rawMask[1]&(1<<('\\'-64)) != 0) &&
					hasJSONControlOrLineSep(text) {
					p.jsonParserDiff = true
				}
				p.jsonPendingSensKey = false
			}
		} else if part == plans.FlowJSONString && !p.jsonDeser && scopeTag == plans.JSONArrayScope &&
			(rawMask == nil || rawMask[0]&(1<<'.'|1<<':') != 0) && matchJSONDeserValueMasked(text, true, rawMask) {
			p.jsonDeser = true
		}
		if part == plans.FlowJSONString && !p.jsonHPP && rawMask != nil &&
			rawMask[0]&((1<<'=')|(1<<'&')) == ((1<<'=')|(1<<'&')) &&
			rawMask[0]&(1<<'\n'|1<<'\r'|1<<'<') == 0 && len(text) >= 7 && len(text) <= 256 {
			tb := unsafe.Slice(unsafe.StringData(text), len(text))
			if !sliceHasPrefixASCII(tb, "http://") && !sliceHasPrefixASCII(tb, "https://") {
				if pH := hppScalarTokens(nil, tb, rawMask, unknownScalarFacts); pH.family == ClassHPP {
					p.jsonHPP = true
				}
			}
		}
		if p.jsonArrAuthDepth != 0 && scopeTag == plans.JSONArrayScope && scopeDepth == p.jsonArrAuthDepth+1 {
			if !p.jsonArrAuthHasVal {
				p.jsonArrAuthVal = text
				p.jsonArrAuthHasVal = true
			} else if p.jsonArrAuthVal != text &&
				hppAuthorityConflict(unsafe.Slice(unsafe.StringData(p.jsonArrAuthKey), len(p.jsonArrAuthKey)), unsafe.Slice(unsafe.StringData(p.jsonArrAuthVal), len(p.jsonArrAuthVal)), unsafe.Slice(unsafe.StringData(text), len(text))) {
				p.jsonAuthTamper = true
			}
		}
		if part == plans.FlowJSONLiteral && scopeTag != 0 && isNonRFCJSONLiteral(text) {
			p.jsonParserDiff = true
		}
		if slots != nil {
			isStrFlag := uint16(0)
			if part == plans.FlowJSONString {
				isStrFlag = jsonKeyFlagIsStr
			}
			if p.jsonCurIdx >= 0 && scopeID == p.jsonCurScope {
				slots[p.jsonCurIdx].valHash = fnv1aString(text)
				slots[p.jsonCurIdx].valLen = int32(len(text))
				slots[p.jsonCurIdx].flags |= jsonKeyFlagHasVal | isStrFlag
				p.jsonCurIdx = -1
			} else if p.jsonDupActive && p.jsonDupIdx >= 0 && scopeID == p.jsonDupScope {
				sl := &slots[p.jsonDupIdx]
				vh := fnv1aString(text)
				diffVal := sl.flags&jsonKeyFlagHasVal == 0 || vh != sl.valHash || int32(len(text)) != sl.valLen || (sl.flags&jsonKeyFlagIsStr) != isStrFlag
				if diffVal && (p.jsonDupFlags&(jsonKeyFlagSensitive|jsonKeyFlagEscaped|jsonKeyFlagPadded) != 0 || p.jsonKeyCount <= 8) {
					p.jsonParserDiff = true
					if p.jsonDupFlags&jsonKeyFlagAuth != 0 {
						p.jsonAuthTamper = true
					}
				}
				p.jsonDupIdx = -1
				p.jsonDupActive = false
			}
		}
		handledCLTE := false
		if p.jsonPendingAny {
			if p.jsonPendingCL && parent == p.jsonPendingCLPar {
				p.jsonPendingCL = false
				p.recordJSONCL(text)
				handledCLTE = true
			} else if p.jsonPendingTE && parent == p.jsonPendingTEPar {
				p.jsonPendingTE = false
				p.jsonHaveTE = true
				if p.jsonHaveCL {
					p.jsonSmuggle = true
				}
				handledCLTE = true
			}
			p.jsonPendingAny = p.jsonPendingCL || p.jsonPendingTE
		}
		if !handledCLTE && p.jsonSawHeaders && parent == p.jsonHeadersParent {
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
		if p.jsonSeen && len(text) >= 1 {
			if text[0] == '}' || text[0] == ']' || text[0] == ',' || text[0] == '\'' ||
				(len(text) >= 2 && text[0] == '/' && (text[1] == '*' || text[1] == '/')) {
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
		if lf.Raw.Mask[1]&(1<<('['-64)) != 0 ||
			(lf.Raw.Mask[0]&((1<<'%')|(1<<'5')) == ((1<<'%')|(1<<'5')) && maskLetter(&lf.Raw.Mask, 'b') && protoLitPct5B.Index(raw) >= 0) {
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
		p.queryUpload.observeKV(hdrName, text)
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
			if id.Part == plans.FlowFormValue {
				p.formUpload.observeKV(hdrName, text)
			}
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
	if p.jsonSeen && !p.jsonParserDiff {
		if p.jsonSchemaAnyOneAll >= 5 ||
			(p.jsonMaxDepth >= 12 && p.jsonSchemaProps >= 6 && p.jsonSchemaTypes >= 6) ||
			(p.jsonSchemaDefs > 0 && p.jsonSchemaRefs >= 2 && (p.jsonSchemaRefs >= 3 || p.jsonSchemaFlags&1 != 0) && p.jsonSchemaFlags&2 == 0) {
			p.jsonParserDiff = true
		}
	}
	if !p.uploadBehavior && p.queryValueCount+p.bodyValueCount >= 2 && p.queryValueCount+p.bodyValueCount <= 16 {
		if beh := p.queryUpload.eval(true, false); beh != 0 {
			p.uploadTupleBeh, p.uploadTupleLoc = beh, LocQuery
		} else if beh := p.formUpload.eval(true, false); beh != 0 {
			p.uploadTupleBeh, p.uploadTupleLoc = beh, LocBody
		} else if beh := p.jsonUpload.eval(false, true); beh != 0 {
			p.uploadTupleBeh, p.uploadTupleLoc = beh, LocBody
		}
	}
}

func isUploadFilenameKey(k string) bool {
	b := unsafe.Slice(unsafe.StringData(k), len(k))
	return eqFoldASCII(b, "filename") || eqFoldASCII(b, "file") || eqFoldASCII(b, "file_name") || eqFoldASCII(b, "upload_file")
}

func isUploadContentTypeKey(k string) bool {
	b := unsafe.Slice(unsafe.StringData(k), len(k))
	return eqFoldASCII(b, "content_type") || eqFoldASCII(b, "contenttype") || eqFoldASCII(b, "content-type") ||
		eqFoldASCII(b, "mime") || eqFoldASCII(b, "mime_type") || eqFoldASCII(b, "mimetype")
}

func isUploadBodyKey(k string) bool {
	b := unsafe.Slice(unsafe.StringData(k), len(k))
	return eqFoldASCII(b, "content") || eqFoldASCII(b, "body") || eqFoldASCII(b, "data")
}

func (u *httpUploadTuple) observeKV(k, v string) {
	if len(k) < 4 || len(k) > 12 || len(v) == 0 || len(v) > 512 {
		return
	}
	switch k[0] | 32 {
	case 'f', 'u', 'c', 'm', 'b', 'd':
		switch {
		case !u.hasFn && isUploadFilenameKey(k):
			u.fn, u.hasFn = v, true
		case !u.hasCT && isUploadContentTypeKey(k):
			u.ct, u.hasCT = v, true
		case !u.hasBody && isUploadBodyKey(k):
			u.body, u.hasBody = v, true
		}
	}
}

func decodeUploadTupleStr(s string, isForm, isJSON bool, dst []byte) []byte {
	raw := trimScalar(unsafe.Slice(unsafe.StringData(s), len(s)))
	if len(raw) == 0 || len(raw) > cap(dst) {
		return raw
	}
	if isForm && (findByte(raw, '%') >= 0 || findByte(raw, '+') >= 0) {
		if dec, ok := singlePercentDecodeKeepNul(raw, true, dst); ok {
			return trimScalar(dec)
		}
	}
	if isJSON && findByte(raw, '\\') >= 0 {
		if dec, ok := decodeJSONFieldStream(raw, dst, false); ok {
			return trimScalar(dec)
		}
	}
	return raw
}

func (u *httpUploadTuple) eval(isForm, isJSON bool) int32 {
	if !u.hasFn || !u.hasCT {
		return 0
	}
	var fnBuf, ctBuf [256]byte
	fn := decodeUploadTupleStr(u.fn, isForm, isJSON, fnBuf[:0])
	ct := decodeUploadTupleStr(u.ct, isForm, isJSON, ctBuf[:0])
	if len(fn) < 5 || len(ct) < 6 || fn[0] == '.' {
		return 0
	}
	dot := findLastByte(fn, '.')
	if dot <= 0 || !isSafePathStem(fn[:dot]) {
		return 0
	}
	ext := fn[dot+1:]
	if isPrimaryScriptExt(ext) {
		var bBuf [512]byte
		var bodyDec []byte
		if u.hasBody {
			bodyDec = decodeUploadTupleStr(u.body, isForm, isJSON, bBuf[:0])
		}
		if sliceHasPrefixASCII(ct, "image/") ||
			(sliceHasPrefixASCII(ct, "text/plain") && !(eqFoldASCII(ext, "asp") && isPassiveASPTemplateBody(bodyDec))) {
			if eqFoldASCII(ext, "asp") || eqFoldASCII(ext, "aspx") || eqFoldASCII(ext, "ashx") || eqFoldASCII(ext, "asmx") {
				return scalarBehServerScript
			}
			return scalarBehFileUpload
		}
		if sliceHasPrefixASCII(ct, "application/octet-stream") {
			allowOctet := !eqFoldASCII(ext, "asp") && !eqFoldASCII(ext, "ashx")
			if !allowOctet && len(bodyDec) > 0 {
				allowOctet = hasToken(bodyDec, "<%@ page")
			}
			if allowOctet {
				return scalarBehFileUpload
			}
		}
	} else if isSafeTailExt(ext) && !isExecExt(ext) && isExecMIMEToken(ct) {
		return scalarBehFileUpload
	}
	return 0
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
