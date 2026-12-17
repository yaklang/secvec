package secvec

import (
	"encoding/binary"
	"math"
	"net/netip"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
)

type uriSSRFModule struct {
	spec *embedRulesSpec
}

func newURISSRFModule(spec *embedRulesSpec) ragel.Module {
	return &uriSSRFModule{spec: spec}
}

func (m *uriSSRFModule) Name() string { return "uri_ssrf" }

var (
	uriAuthAC  *miniMaskAC
	uriRedirAC *miniMaskAC
)

const (
	uriACBitInternal = iota
	uriACBitOctal
)

const (
	redirBitAuthCue = iota
	redirBitStrongKey
	redirBitRKKey
	redirBitAnyKey
	redirBitAmbigKey
	redirBitRootInteract
	redirBitOAST
	redirBitCallbackLabel
)

func init() {
	uriAuthAC = newMiniMaskAC([]miniMaskACPat{
		{uriACBitInternal, "localhost"},
		{uriACBitInternal, "127."},
		{uriACBitInternal, "169.254."},
		{uriACBitInternal, "10."},
		{uriACBitInternal, "192.168."},
		{uriACBitInternal, "172."},
		{uriACBitInternal, "0.0.0.0"},
		{uriACBitInternal, "metadata."},
		{uriACBitInternal, "0x7f"},
		{uriACBitOctal, "0177"},
		{uriACBitInternal, "[::"},
	})

	var redirPats []miniMaskACPat
	for _, kw := range []string{"logout", "logoff", "signout", "redirect.", "redir."} {
		redirPats = append(redirPats, miniMaskACPat{redirBitAuthCue, kw})
	}
	for _, kw := range []string{
		"redirecturl=", "redirect_url=", "returnurl=", "return_url=",
		"return_to=", "returnto=", "sapexiturl=", "forward=", "forward_url=", "forwardurl=",
		"goto=", "rurl=", "dest=", "dest_url=", "destination=", "next_url=",
	} {
		redirPats = append(redirPats, miniMaskACPat{redirBitStrongKey, kw})
	}
	for _, kw := range []string{"return=", "redirect=", "url=", "next=", "target="} {
		redirPats = append(redirPats, miniMaskACPat{redirBitRKKey, kw})
	}
	for _, kw := range []string{
		"redirect=", "redirect_uri=", "return=",
		"next=", "continue=", "out=", "jump=", "to=",
	} {
		redirPats = append(redirPats, miniMaskACPat{redirBitAnyKey, kw})
	}
	for _, kw := range []string{"url=", "target=", "view=", "u=", "uri="} {
		redirPats = append(redirPats, miniMaskACPat{redirBitAmbigKey, kw})
	}
	for _, kw := range []string{
		"=http://interact.sh", "=https://interact.sh",
		"=http://www.interact.sh", "=https://www.interact.sh",
	} {
		redirPats = append(redirPats, miniMaskACPat{redirBitRootInteract, kw})
	}
	for _, kw := range []string{
		"interact.sh", "interactsh", "oastify.com", "burpcollaborator",
		"evil.com", "evil.tld", "attacker.com", "attacker.tld",
	} {
		redirPats = append(redirPats, miniMaskACPat{redirBitOAST, kw})
	}
	redirPats = append(redirPats, miniMaskACPat{redirBitCallbackLabel, "oast."})
	uriRedirAC = newMiniMaskAC(redirPats)
}

func (m *uriSSRFModule) Register(b *ragel.Builder) {
	f := &m.spec.flags
	r := &m.spec.regs
	subs := &m.spec.subs

	f.urlSchemePrefix = b.Flag("url_scheme_prefix")
	f.uriSchemeGopher = b.Flag("uri_scheme_gopher")
	f.schemeRelJS = b.Flag("scheme_rel_js")
	f.trailingDotDot = b.Flag("trailing_dot_dot")
	f.trailingRootInteract = b.Flag("trailing_root_interact")
	f.dangerSchemeWithHost = b.Flag("danger_scheme_with_host")
	f.cleanDangerRedirCandidate = b.Flag("clean_danger_redir_cand")
	f.publicDocConfigSlugURL = b.Flag("public_doc_config_slug_url")

	r.obfSSRFRisk = b.Reg("obf_ssrf_risk")
	r.obfRedirRisk = b.Reg("obf_redir_risk")
	r.bareOpenRedirScore = b.Reg("bare_open_redir_score")
	r.ctxOpenRedirNoCanaryScore = b.Reg("ctx_open_redir_no_canary")
	r.ctxOpenRedirWithCanaryScore = b.Reg("ctx_open_redir_with_canary")

	b.PrefixFlag(ragel.PrefixTrimSOI, true, f.urlSchemePrefix,
		"http://", "https://", "gopher://", "dict://", "file://", "tftp://", "jar:", "phar://",
	)
	b.PrefixFlag(ragel.PrefixTrimSOI, true, f.uriSchemeGopher, "gopher://")
	b.PrefixFlag(ragel.PrefixTrimSOI, true, f.schemeRelJS,
		"//javascript:", "//\\javascript:", "/\t/javascript:", "<>javascript:",
	)
	b.TrimSuffixFlag(false, f.trailingDotDot, "/..", "\\..")
	b.TrimSuffixFlag(true, f.trailingRootInteract, "://interact.sh", "://interact.sh/")

	schemeHostCharMask := ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._[")
	b.RuleFlag(f.dangerSchemeWithHost, b.GuardNextInSet(
		schemeHostCharMask,
		ciLitGroupNoGate(b, "gopher://", "dict://", "phar://", "expect://", "tftp://", "file:///"),
	))

	wordByteMask := ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
	openAuthPrevMask := ragel.BuildByteSetMask("=\"' \t<(")

	subs.uriAuth = b.RegisterTrackState("uri_auth_lex", false, func() ragel.TrackState {
		return &uriAuthTrackState{spec: m.spec}
	})
	subs.uriRedir = b.RegisterTrackState("uri_redir_lex", true, func() ragel.TrackState {
		return &uriRedirTrackState{spec: m.spec}
	})

	b.OnMatch(b.GuardPrevInSet(wordByteMask, b.Lit("://")), func(ctx *ragel.ActionCtx) {
		ua := ctx.TrackState(subs.uriAuth).(*uriAuthTrackState)
		if ua.active {
			ua.finish(ctx)
		}
		ua.Reset()
		ctx.EnterSubMachine(subs.uriAuth)
		ua.active = true
		ua.sawProtoSep = true
	})
	b.OnMatch(ciLitGroupNoGate(b, "http:\\", "http:/\\", "https:\\", "https:/\\"), func(ctx *ragel.ActionCtx) {
		ua := ctx.TrackState(subs.uriAuth).(*uriAuthTrackState)
		if ua.active {
			ua.finish(ctx)
		}
		ua.Reset()
		ctx.EnterSubMachine(subs.uriAuth)
		ua.active = true
		ua.seedBackslash()
	})
	b.OnMatch(b.GuardPrevBoundary(openAuthPrevMask, b.Lit("//")), func(ctx *ragel.ActionCtx) {
		ua := ctx.TrackState(subs.uriAuth).(*uriAuthTrackState)
		if ua.active {
			ua.finish(ctx)
		}
		ua.Reset()
		ctx.EnterSubMachine(subs.uriAuth)
		ua.active = true
	})
}

// ==================== Dormant Authority Lexer (classifyObfuscatedURLHost) ====================

type uriAuthTrackState struct {
	spec         *embedRulesSpec
	active       bool
	sawProtoSep  bool
	seededBS     bool
	n            int
	authBuf      [256]byte
	hasBackslash bool
	inBr         bool
	brOverflow   bool
	firstAngle   int
	lastAt       int
	firstSoftSep int
}

func (u *uriAuthTrackState) Reset() {
	u.active = false
	u.sawProtoSep = false
	u.seededBS = false
	u.n = 0
	u.hasBackslash = false
	u.inBr = false
	u.brOverflow = false
	u.firstAngle = -1
	u.lastAt = -1
	u.firstSoftSep = -1
}

func (u *uriAuthTrackState) seedBackslash() {
	u.authBuf[0] = '\\'
	u.n = 1
	u.hasBackslash = true
	u.seededBS = true
}

func (u *uriAuthTrackState) Step(ctx *ragel.ActionCtx, b byte) bool {
	if !u.active {
		return false
	}
	// RFC 8259 JSON-escaped forward slash in "https:\/\/host\/":
	// after matching "https:\" (seededBS, n==1), an immediate '/' is JSON "\/" not a backslash host.
	if u.seededBS && u.n == 1 && b == '/' {
		u.active = false
		return false
	}
	if u.n == 0 && b == '/' {
		return true
	}
	if u.n == 0 && b == '[' {
		u.inBr = true
	}
	if u.inBr {
		if b == ']' {
			u.inBr = false
			if u.n < len(u.authBuf) {
				u.authBuf[u.n] = asciiLowerLUT[b]
				u.n++
			}
			return true
		}
		if b <= ' ' || b == '"' || b == '\'' || b == '<' || b == '>' {
			u.finish(ctx)
			return false
		}
		if u.n < len(u.authBuf) {
			u.authBuf[u.n] = asciiLowerLUT[b]
			u.n++
		}
		return true
	}
	if b == '/' || b == '?' || b == '#' || b <= ' ' || b == '"' || b == '\'' ||
		b == ')' || b == '}' || b == ',' || b == ';' {
		u.finish(ctx)
		return false
	}
	lb := asciiLowerLUT[b]
	if lb == '\\' {
		u.hasBackslash = true
	} else if lb == '@' {
		u.lastAt = u.n
	} else if lb == '<' || lb == '>' {
		if u.firstAngle < 0 {
			u.firstAngle = u.n
		}
	}
	if u.n < len(u.authBuf) {
		u.authBuf[u.n] = lb
		u.n++
	}
	return true
}

func (u *uriAuthTrackState) OnEOF(ctx *ragel.ActionCtx) {
	if u.active {
		u.finish(ctx)
	}
}

// An octal prefix inside a non-zero decimal label is not an address.
// Accept only a complete subdomain followed by alphabetic DNS labels.
// Numeric addresses, userinfo, escaped bytes and ambiguous hosts stay
// on the conservative path. The caller still checks the destination.
func decimalDNSSubdomain(host []byte) bool {
	if len(host) == 0 || host[0] < '1' || host[0] > '9' {
		return false
	}
	i := 1
	for i < len(host) && host[i] >= '0' && host[i] <= '9' {
		i++
	}
	if i > 63 || i == len(host) || host[i] != '.' {
		return false
	}
	labels, size := 0, 0
	for _, c := range host[i+1:] {
		if c == '.' && size > 0 {
			labels++
			size = 0
		} else if c >= 'a' && c <= 'z' && size < 63 {
			size++
		} else {
			return false
		}
	}
	return labels > 0 && size >= 2
}

func (u *uriAuthTrackState) finish(ctx *ragel.ActionCtx) {
	u.active = false
	end := u.n
	if u.firstAngle >= 0 && u.lastAt < u.firstAngle {
		end = u.firstAngle
	}
	auth := u.authBuf[:end]
	if len(auth) == 0 {
		return
	}
	r := &u.spec.regs
	var bestSSRF, bestRedir float32

	if u.hasBackslash {
		// Match only the bounded authority retained above. An earlier
		// angle bracket can have excluded bytes seen by Step.
		var hits uint64
		var st uint16
		sawBackslash := false
		for _, c := range auth {
			sawBackslash = sawBackslash || c == '\\'
			var mask uint64
			st, mask, _ = uriAuthAC.step(st, c)
			hits |= mask
		}
		if sawBackslash {
			k := 0
			for k < len(auth) && auth[k] == '\\' {
				k++
			}
			stripped := auth[k:]
			if hits&(1<<uriACBitOctal) != 0 && u.seededBS && k == 2 && u.firstAngle < 0 &&
				u.n < len(u.authBuf) && decimalDNSSubdomain(stripped) {
				hits &^= 1 << uriACBitOctal
			}
			if hits != 0 {
				bestSSRF = 0.92
			} else if len(stripped) >= 3 && stripped[0] != '*' && hasHostDotOrIdeographicStop(stripped) {
				// Require a real dot-qualified host after stripping leading backslashes,
				// avoiding JSON-escaped quotes/slashes (e.g. "//*[@id=\"lede\"]" or "https:\/").
				bestRedir = 0.92
			}
			auth = stripped
			if len(auth) == 0 {
				if bestSSRF > 0 {
					ctx.SetRegMax(r.obfSSRFRisk, int32(math.Round(float64(bestSSRF)*100)))
				}
				if bestRedir > 0 {
					ctx.SetRegMax(r.obfRedirRisk, int32(math.Round(float64(bestRedir)*100)))
				}
				return
			}
		}
	}

	lastAt := -1
	for i := len(auth) - 1; i >= 0; i-- {
		if auth[i] == '@' {
			lastAt = i
			break
		}
	}
	if lastAt >= 0 {
		auth = auth[lastAt+1:]
		if len(auth) == 0 {
			if bestSSRF > 0 {
				ctx.SetRegMax(r.obfSSRFRisk, int32(math.Round(float64(bestSSRF)*100)))
			}
			if bestRedir > 0 {
				ctx.SetRegMax(r.obfRedirRisk, int32(math.Round(float64(bestRedir)*100)))
			}
			return
		}
	}

	if auth[0] == '[' {
		endBr := -1
		for i := 1; i < len(auth); i++ {
			if auth[i] == ']' {
				endBr = i
				break
			}
		}
		if endBr > 1 && isInternalIPv6Authority(auth[1:endBr]) {
			ctx.SetRegMax(r.obfSSRFRisk, 96)
		}
		if bestRedir > 0 {
			ctx.SetRegMax(r.obfRedirRisk, int32(math.Round(float64(bestRedir)*100)))
		}
		return
	}

	host := auth
	colon := -1
	for i := len(host) - 1; i >= 0; i-- {
		if host[i] == ':' {
			colon = i
			break
		}
	}
	if colon >= 0 {
		port := host[colon+1:]
		allDig := len(port) > 0
		for _, pb := range port {
			if pb < '0' || pb > '9' {
				allDig = false
				break
			}
		}
		if allDig {
			host = host[:colon]
		}
	}
	if len(host) > 0 && host[len(host)-1] == '.' {
		host = host[:len(host)-1]
	}
	if len(host) == 0 {
		if bestSSRF > 0 {
			ctx.SetRegMax(r.obfSSRFRisk, int32(math.Round(float64(bestSSRF)*100)))
		}
		if bestRedir > 0 {
			ctx.SetRegMax(r.obfRedirRisk, int32(math.Round(float64(bestRedir)*100)))
		}
		return
	}
	if sliceEqualASCII(host, "localhost") || sliceEqualASCII(host, "ip6-loopback") {
		if 0.86 > bestSSRF {
			bestSSRF = 0.86
		}
		ctx.SetRegMax(r.obfSSRFRisk, int32(math.Round(float64(bestSSRF)*100)))
		if bestRedir > 0 {
			ctx.SetRegMax(r.obfRedirRisk, int32(math.Round(float64(bestRedir)*100)))
		}
		return
	}
	if sliceHasSuffixASCII(host, ".nip.io") || sliceHasSuffixASCII(host, ".sslip.io") ||
		sliceHasSuffixASCII(host, ".xip.io") || sliceHasSuffixASCII(host, ".localtest.me") ||
		sliceHasSuffixASCII(host, ".lvh.me") || sliceHasSuffixASCII(host, ".vcap.me") ||
		sliceHasSuffixASCII(host, ".localhost") || sliceHasSuffixASCII(host, ".svc.cluster.local") ||
		sliceHasSuffixASCII(host, ".cluster.local") || sliceHasSuffixASCII(host, ".internal") ||
		sliceEqualASCII(host, "metadata.goog") || sliceEqualASCII(host, "metadata.google.internal") ||
		sliceEqualASCII(host, "100.100.100.200") || hasEnclosedAlnumUTF8(host) {
		ctx.SetRegMax(r.obfSSRFRisk, 95)
		if bestRedir > 0 {
			ctx.SetRegMax(r.obfRedirRisk, int32(math.Round(float64(bestRedir)*100)))
		}
		return
	}
	s, rd := scoreObfuscatedNumericHost(host)
	if s > bestSSRF {
		bestSSRF = s
	}
	if rd > bestRedir {
		bestRedir = rd
	}
	if bestSSRF > 0 {
		ctx.SetRegMax(r.obfSSRFRisk, int32(math.Round(float64(bestSSRF)*100)))
	}
	if bestRedir > 0 {
		ctx.SetRegMax(r.obfRedirRisk, int32(math.Round(float64(bestRedir)*100)))
	}
}

// ==================== Early-Parking Short URI / OpenRedirect Lexer ====================

type uriRedirTrackState struct {
	spec     *embedRulesSpec
	dead     bool
	leadDone bool

	buf [516]byte
	n   int

	pendWS         [16]byte
	pendWSCnt      int
	pendSpaceCnt   int
	pendNewlineCnt int
	trimSpaces     int

	seenQ         bool
	qPos          int
	acState       uint16
	authCueSeen   bool
	redirPathAuth bool

	strongMatch bool
	rkMatch     bool
	anyMatch    bool
	ambigMatch  bool
	rootMatch   bool
	hasOAST     bool
	firstOAST   int
	lastOAST    int

	pendKeyMask uint8 // bit1=strong, bit2=rk, bit3=any, bit4=ambig, bit5=rootTarget
	pendKeyEnd  int
	pendRoot    bool
}

func (u *uriRedirTrackState) Reset() {
	u.dead = false
	u.leadDone = false
	u.n = 0
	u.pendWSCnt = 0
	u.pendSpaceCnt = 0
	u.pendNewlineCnt = 0
	u.trimSpaces = 0
	u.seenQ = false
	u.qPos = -1
	u.acState = 0
	u.authCueSeen = false
	u.redirPathAuth = false
	u.strongMatch = false
	u.rkMatch = false
	u.anyMatch = false
	u.ambigMatch = false
	u.rootMatch = false
	u.hasOAST = false
	u.firstOAST = -1
	u.lastOAST = -1
	u.pendKeyMask = 0
	u.pendKeyEnd = 0
	u.pendRoot = false
}

// Apply the same label boundary as the Ragel target and callback flags.
func redirHasCallback(bits uint64, seen []byte) bool {
	if bits&(1<<redirBitOAST) != 0 {
		return true
	}
	if bits&(1<<redirBitCallbackLabel) == 0 {
		return false
	}
	if len(seen) <= len("oast.") {
		return true
	}
	prev := seen[len(seen)-len("oast.")-1]
	return callbackBoundary[prev>>6]&(1<<(prev&63)) != 0
}

func (u *uriRedirTrackState) pushTrimmedByte(lb byte) bool {
	if u.n >= 512 {
		u.dead = true
		return false
	}
	idx := u.n
	u.buf[idx] = lb
	u.n++

	if lb == '?' {
		if !u.seenQ {
			u.seenQ = true
			u.qPos = idx
		}
		if u.authCueSeen {
			u.redirPathAuth = true
		}
	}

	if u.pendRoot && idx == u.pendKeyEnd {
		if lb == '/' || lb == '?' || lb == '#' || lb == '&' {
			u.rootMatch = true
		}
		u.pendRoot = false
	}

	if u.pendKeyMask != 0 {
		off := idx - u.pendKeyEnd
		val := u.buf[u.pendKeyEnd : idx+1]
		done, okStrict, okRelaxed := checkRedirValSchemePrefix(val)
		if okRelaxed {
			if (u.pendKeyMask & 1) != 0 {
				u.strongMatch = true
			}
			if (u.pendKeyMask & 4) != 0 {
				u.anyMatch = true
			}
			if (u.pendKeyMask & 8) != 0 {
				u.ambigMatch = true
			}
			u.pendKeyMask &^= 1 | 4 | 8
		}
		if okStrict {
			if (u.pendKeyMask & 2) != 0 {
				u.rkMatch = true
			}
			u.pendKeyMask &^= 2
		}
		if done || off >= 8 {
			u.pendKeyMask = 0
		}
	}

	var o0 uint64
	u.acState, o0, _ = uriRedirAC.step(u.acState, lb)
	if o0 != 0 {
		if redirHasCallback(o0, u.buf[:idx+1]) {
			u.hasOAST = true
			if u.firstOAST < 0 {
				u.firstOAST = idx
			}
			u.lastOAST = idx
		}
		if (o0&(1<<redirBitAuthCue)) != 0 && !u.seenQ {
			u.authCueSeen = true
		}
		if (o0 & (1 << redirBitRootInteract)) != 0 {
			u.pendRoot = true
			u.pendKeyEnd = idx + 1
		}
		checkKey := func(bit uint8, lengths []int, needAfterQ bool, allowHyphen bool) {
			for _, l := range lengths {
				ms := idx + 1 - l
				if ms < 0 {
					continue
				}
				if needAfterQ {
					if !u.seenQ || ms <= u.qPos {
						continue
					}
					prev := u.buf[ms-1]
					if prev == '?' || prev == '&' || prev == ';' {
						u.pendKeyMask |= bit
						u.pendKeyEnd = idx + 1
						return
					}
				} else {
					if ms == 0 {
						u.pendKeyMask |= bit
						u.pendKeyEnd = idx + 1
						return
					}
					prev := u.buf[ms-1]
					if prev == '?' || prev == '&' || prev == ';' || (allowHyphen && (prev == '_' || prev == '-')) {
						u.pendKeyMask |= bit
						u.pendKeyEnd = idx + 1
						return
					}
				}
			}
		}
		var newMask uint8
		prevEnd := u.pendKeyEnd
		if (o0 & (1 << redirBitStrongKey)) != 0 {
			checkKey(1, []int{12, 13, 10, 11, 9, 8, 5}, false, false)
			newMask |= u.pendKeyMask & 1
		}
		if (o0&(1<<redirBitRKKey)) != 0 && !u.rkMatch {
			checkKey(2, []int{9, 7, 4, 5}, true, false)
			newMask |= u.pendKeyMask & 2
		}
		if (o0 & (1 << redirBitAnyKey)) != 0 {
			checkKey(4, []int{13, 9, 7, 5, 4, 3}, false, true)
			newMask |= u.pendKeyMask & 4
		}
		if (o0 & (1 << redirBitAmbigKey)) != 0 {
			checkKey(8, []int{7, 5, 4, 2}, false, false)
			newMask |= u.pendKeyMask & 8
		}
		if newMask != 0 && u.pendKeyEnd != idx+1 {
			_ = prevEnd
		}
	}
	return true
}

func checkRedirValSchemePrefix(val []byte) (done bool, okStrict bool, okRelaxed bool) {
	if len(val) == 0 {
		return false, false, false
	}
	switch val[0] {
	case '/':
		if len(val) == 1 {
			return false, false, false
		}
		ok := val[1] == '/' || val[1] == '\\'
		return true, ok, ok
	case 'h':
		switch len(val) {
		case 1:
			return false, false, false
		case 2:
			return val[1] != 't', false, false
		case 3:
			return val[2] != 't', false, false
		case 4:
			return val[3] != 'p', false, false
		case 5:
			if val[4] == ':' {
				return false, false, true
			}
			if val[4] == 's' {
				return false, false, false
			}
			return true, false, false
		case 6:
			if val[4] == ':' {
				if val[5] == '/' {
					return false, false, true
				}
				return true, false, true
			}
			if val[5] == ':' {
				return false, false, true
			}
			return true, false, false
		case 7:
			if val[4] == ':' {
				ok := val[5] == '/' && val[6] == '/'
				return true, ok, ok
			}
			if val[5] == ':' && val[6] == '/' {
				return false, false, true
			}
			return true, false, false
		case 8:
			if val[4] == 's' && val[5] == ':' && val[6] == '/' && val[7] == '/' {
				return true, true, true
			}
			return true, false, false
		default:
			return true, false, false
		}
	default:
		return true, false, false
	}
}

func (u *uriRedirTrackState) Step(_ *ragel.ActionCtx, _ byte) bool {
	return false
}

func (u *uriRedirTrackState) EOFOnly() bool { return true }

func (u *uriRedirTrackState) stepByte(b byte) bool {
	if u.dead {
		return false
	}
	isWS := trimWSLUT[b]
	if !u.leadDone {
		if isWS {
			return true
		}
		u.leadDone = true
	}
	if isWS {
		if b == '\r' || b == '\n' {
			u.pendNewlineCnt++
		}
		if b == ' ' {
			u.pendSpaceCnt++
		}
		if u.pendWSCnt < len(u.pendWS) {
			u.pendWS[u.pendWSCnt] = b
			u.pendWSCnt++
		}
		return true
	}
	if u.pendWSCnt > 0 {
		if u.pendNewlineCnt > 0 {
			u.dead = true
			return false
		}
		u.trimSpaces += u.pendSpaceCnt
		if u.trimSpaces > 2 || u.n+u.pendWSCnt >= 512 {
			u.dead = true
			return false
		}
		for k := 0; k < u.pendWSCnt; k++ {
			if !u.pushTrimmedByte(u.pendWS[k]) {
				return false
			}
		}
		u.pendWSCnt = 0
		u.pendSpaceCnt = 0
		u.pendNewlineCnt = 0
	}
	return u.pushTrimmedByte(asciiLowerLUT[b])
}

func (u *uriRedirTrackState) OnEOF(ctx *ragel.ActionCtx) {
	f := &u.spec.flags
	if !ctx.Flag(f.urlAuthCue) && !ctx.Flag(f.openRedirHint) {
		return
	}
	tb := ctx.TrackBytes()
	for i := 0; i < len(tb); i++ {
		if !u.stepByte(tb[i]) {
			break
		}
	}
	if u.dead || u.n < 6 || u.n > 512 {
		return
	}
	s := u.buf[:u.n]
	r := &u.spec.regs

	if u.pendRoot {
		u.rootMatch = true
	}
	if u.redirPathAuth {
		ctx.SetFlag(f.redirPathAuthCue)
	}

	// Check isBenignPublicDocConfigSlugURL
	if (sliceHasPrefixASCII(s, "https://") || sliceHasPrefixASCII(s, "http://")) &&
		!ragel.HasAnyByteInSlice(s, &maskURISlugInvalid) &&
		!ctx.Flag(f.docSlugCritTarget) && ctx.Flag(f.docConfigSlug) {
		ctx.SetFlag(f.publicDocConfigSlugURL)
	}

	// Check dangerCheckCleanForRedir structural URI condition
	if u.n >= 12 && u.n <= 384 && u.trimSpaces == 0 && !u.specHasBadDangerChars(s) {
		var rest []byte
		if sliceHasPrefixASCII(s, "https://") {
			rest = s[8:]
		} else if sliceHasPrefixASCII(s, "http://") {
			rest = s[7:]
		} else if sliceHasPrefixASCII(s, "//") {
			rest = trimLeftSlashTab(s)
		}
		if rest != nil {
			rest = trimLeftSlashTab(rest)
			sl := findByte(rest, '/')
			if sl > 3 {
				host := rest[:sl]
				if at := findLastByte(host, '@'); at >= 0 {
					host = host[at+1:]
				}
				if hasHostDotOrIdeographicStop(host) {
					ctx.SetFlag(f.cleanDangerRedirCandidate)
				}
			}
		}
	}

	// 1. Bare OpenRedirect score (0 or 92)
	if score := u.evalBareOpenRedir(ctx, s); score > 0 {
		ctx.SetRegMax(r.bareOpenRedirScore, score)
	}

	// 2. Contextual OpenRedirect scores (with and without OAST canary)
	if u.n >= 10 && s[0] != '#' && s[0] != '>' && !ctx.Flag(f.redirBlockCue) {
		sTrimTrail := trimRightSet(s, "/?#")
		rootInteract := sliceEqualASCII(sTrimTrail, "http://interact.sh") ||
			sliceEqualASCII(sTrimTrail, "https://interact.sh") ||
			sliceEqualASCII(sTrimTrail, "http://www.interact.sh") ||
			sliceEqualASCII(sTrimTrail, "https://www.interact.sh")
		queryProtoHit := (s[0] == '/' || findByte(s, '?') > 0) &&
			!hasAnyRedirSpaceAngleParen(s) && ctx.Flag(f.redirQueryProto)

		if rootInteract || queryProtoHit || u.rootMatch || u.strongMatch {
			ctx.SetRegMax(r.ctxOpenRedirNoCanaryScore, 94)
			ctx.SetRegMax(r.ctxOpenRedirWithCanaryScore, 94)
			return
		}
		isOAuth2 := (sliceHasPrefixASCII(s, "https://") || sliceHasPrefixASCII(s, "http://")) && ctx.Flag(f.redirOAuth2)
		if !isOAuth2 && u.redirPathAuth && u.rkMatch {
			ctx.SetRegMax(r.ctxOpenRedirNoCanaryScore, 94)
		}
		isEndpointOrCanary := ctx.Flag(f.trailingRootInteract) || ctx.Flag(f.redirEndpointCue)
		if u.anyMatch || (isEndpointOrCanary && u.ambigMatch) || (!isOAuth2 && u.redirPathAuth && u.rkMatch) {
			ctx.SetRegMax(r.ctxOpenRedirWithCanaryScore, 94)
		}
	}
}

func (u *uriRedirTrackState) specHasBadDangerChars(s []byte) bool {
	for _, c := range s {
		if c == ' ' || c == '\r' || c == '\n' || c == '\'' || c == '"' || c == '<' || c == '>' {
			return true
		}
	}
	return false
}

func hasAnyRedirSpaceAngleParen(s []byte) bool {
	for _, c := range s {
		if c == ' ' || c == '\t' || c == '<' || c == '>' || c == '[' || c == ']' || c == '(' || c == ')' {
			return true
		}
	}
	return false
}

func (u *uriRedirTrackState) evalBareOpenRedir(ctx *ragel.ActionCtx, orig []byte) int32 {
	if len(orig) < 6 || len(orig) > 384 {
		return 0
	}
	s := orig
	eqLim := minInt(len(s), 17)
	if eq := findByte(s[:eqLim], '='); eq > 0 && eq <= 16 {
		keyOK := true
		for i := 0; i < eq; i++ {
			c := s[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
				keyOK = false
				break
			}
		}
		if keyOK {
			s = trimASCIISpaceBytes(s[eq+1:])
		}
	}
	if len(s) < 6 || (s[0] != '/' && s[0] != 'h') {
		return 0
	}
	for _, c := range s {
		if c == ' ' || c == '\r' || c == '\n' || c == '\'' || c == '"' {
			return 0
		}
	}
	badAngle := -1
	for i, c := range s {
		if c == '<' || c == '>' {
			badAngle = i
			break
		}
	}
	if badAngle >= 0 {
		at := findLastByte(s, '@')
		if at < 0 || badAngle > at {
			return 0
		}
		for i := at + 1; i < len(s); i++ {
			if s[i] == '<' || s[i] == '>' {
				return 0
			}
		}
	}
	// 1. //domain.tld or /\domain.tld or /\t/domain.tld
	if s[0] == '/' && (s[1] == '/' || s[1] == '\\' || (s[1] == '\t' && len(s) > 4 && s[2] == '/')) {
		rest := trimLeftSlashBackslashTab(s)
		if q := findFirstAny2(rest, '?', '#'); q >= 0 {
			rest = rest[:q]
		}
		if at := findLastByte(rest, '@'); at >= 0 && at+4 < len(rest) {
			host := rest[at+1:]
			if sl := findFirstAny2(host, '/', '\\'); sl >= 0 {
				host = host[:sl]
			}
			if hasHostDotOrIdeographicStop(host) {
				return 92
			}
		}
		host := rest
		if sl := findFirstAny2(host, '/', '\\'); sl >= 0 {
			pathPart := host[sl:]
			host = host[:sl]
			// Clean protocol-relative static asset URLs (e.g. //cdn.example.com/pixel.gif or //cdn/style.css)
			// without userinfo '@', backslash, or triple-slash are benign web assets, not open redirects.
			if s[1] == '/' && len(s) > 2 && s[2] != '/' && findByte(s, '\\') < 0 && findByte(s, '@') < 0 &&
				(sliceHasSuffixASCII(pathPart, ".gif") || sliceHasSuffixASCII(pathPart, ".png") ||
					sliceHasSuffixASCII(pathPart, ".jpg") || sliceHasSuffixASCII(pathPart, ".jpeg") ||
					sliceHasSuffixASCII(pathPart, ".webp") || sliceHasSuffixASCII(pathPart, ".ico") ||
					sliceHasSuffixASCII(pathPart, ".css") || sliceHasSuffixASCII(pathPart, ".woff") ||
					sliceHasSuffixASCII(pathPart, ".woff2")) {
				return 0
			}
		}
		if hasHostDotOrIdeographicStop(host) {
			return 92
		}
	}
	// 2. /http://domain, //http://domain, https:\domain or Unicode slash-lookalike
	if sliceHasPrefixASCII(s, "/http://") || sliceHasPrefixASCII(s, "/https://") ||
		sliceHasPrefixASCII(s, "//http://") || sliceHasPrefixASCII(s, "//https://") ||
		sliceHasPrefixASCII(s, "http:\\") || sliceHasPrefixASCII(s, "https:\\") {
		return 92
	}
	if s[0] == '/' && len(s) >= 8 &&
		((s[1] == 0xe3 && s[2] == 0x80 && (s[3] == 0xb5 || s[3] == 0xb1)) ||
			(s[1] == 0xe3 && s[2] == 0x83 && s[3] == 0xbc) ||
			(s[1] == 0xef && s[2] == 0xbc && (s[3] == 0x8f || s[3] == 0xbc))) {
		host := s[4:]
		if sl := findFirstAny3(host, '/', '?', '#'); sl >= 0 {
			host = host[:sl]
		}
		if hasHostDotOrIdeographicStop(host) {
			return 92
		}
	}
	// 3. https://trusted.tld@evil.tld, https:///domain.tld, https://\t/domain.tld, or http://user@[::ffff:...]
	if sliceHasPrefixASCII(s, "http://") || sliceHasPrefixASCII(s, "https://") {
		rest := s[7:]
		if s[4] == 's' {
			rest = s[8:]
		}
		if len(rest) >= 5 && (rest[0] == '/' || rest[0] == '\t') {
			host := trimLeftSlashTab(rest)
			if sl := findFirstAny3(host, '/', '?', '#'); sl >= 0 {
				host = host[:sl]
			}
			if at := findLastByte(host, '@'); at >= 0 {
				host = host[at+1:]
			}
			if hasHostDotOrIdeographicStop(host) {
				return 92
			}
		}
		if sl := findFirstAny3(rest, '/', '?', '#'); sl >= 0 {
			rest = rest[:sl]
		}
		if at := findLastByte(rest, '@'); at > 1 && at+3 < len(rest) {
			userPart := rest[:at]
			hostPart := rest[at+1:]
			hostIsIPOrObf := hostPart[0] == '[' || (hostPart[0] >= '0' && hostPart[0] <= '9')
			userLooksSpoofed := findByte(userPart[1:], '.') >= 0 ||
				findByte(userPart, '%') >= 0 || findByte(userPart, '\\') >= 0 ||
				findByte(userPart, ':') >= 0 || findFirstAny2(userPart, '<', '>') >= 0
			if (hasHostDotOrIdeographicStop(hostPart) || hostIsIPOrObf) && (userLooksSpoofed || hostIsIPOrObf) {
				return 92
			}
		}
	} else if sliceHasPrefixASCII(s, "http:") || sliceHasPrefixASCII(s, "https:") {
		// 4. WHATWG slashless scheme parser differential: http:trusted.tld@0xd8..., http:[::ffff:...], https:www.interact.sh
		rest := s[5:]
		if s[4] == 's' {
			rest = s[6:]
		}
		if sl := findFirstAny3(rest, '/', '?', '#'); sl >= 0 {
			rest = rest[:sl]
		}
		if len(rest) >= 6 && rest[0] != '/' && rest[0] != '\\' {
			if at := findLastByte(rest, '@'); at > 1 && at+3 < len(rest) {
				return 92
			}
			if rest[0] == '[' && rest[len(rest)-1] == ']' && findByte(rest, ':') > 0 {
				return 92
			}
			if sliceHasPrefixASCII(rest, "www.") {
				return 92
			}
			if ctx.Flag(u.spec.flags.oastCanaryHost) {
				st := uint16(0)
				for idx, c := range rest {
					var o0 uint64
					st, o0, _ = uriRedirAC.step(st, c)
					if redirHasCallback(o0, rest[:idx+1]) {
						return 92
					}
				}
			}
			sc, rScore := scoreObfuscatedNumericHost(rest)
			if sliceHasPrefixASCII(rest, "0x") || maxF32(sc, rScore) >= 0.90 {
				return 92
			}
		}
	}
	return 0
}

// ==================== Zero-Bytes-Import Bounded Helpers & Preserved IPv4/IPv6 Scorers ====================

func sliceEqualASCII(a []byte, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if asciiLowerLUT[a[i]] != b[i] {
			return false
		}
	}
	return true
}

func sliceHasPrefixASCII(a []byte, p string) bool {
	if len(a) < len(p) {
		return false
	}
	for i := 0; i < len(p); i++ {
		if asciiLowerLUT[a[i]] != p[i] {
			return false
		}
	}
	return true
}

func sliceHasSuffixASCII(a []byte, s string) bool {
	if len(a) < len(s) {
		return false
	}
	off := len(a) - len(s)
	for i := 0; i < len(s); i++ {
		if asciiLowerLUT[a[off+i]] != s[i] {
			return false
		}
	}
	return true
}

func findByte(b []byte, ch byte) int {
	for i, c := range b {
		if c == ch {
			return i
		}
	}
	return -1
}

func findLastByte(b []byte, ch byte) int {
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] == ch {
			return i
		}
	}
	return -1
}

func findFirstAny2(b []byte, c1, c2 byte) int {
	for i, c := range b {
		if c == c1 || c == c2 {
			return i
		}
	}
	return -1
}

func findFirstAny3(b []byte, c1, c2, c3 byte) int {
	for i, c := range b {
		if c == c1 || c == c2 || c == c3 {
			return i
		}
	}
	return -1
}

func trimLeftSlashTab(b []byte) []byte {
	i := 0
	for i < len(b) && (b[i] == '/' || b[i] == '\t') {
		i++
	}
	return b[i:]
}

func trimLeftSlashBackslashTab(b []byte) []byte {
	i := 0
	for i < len(b) && (b[i] == '/' || b[i] == '\\' || b[i] == '\t') {
		i++
	}
	return b[i:]
}

func trimRightSet(b []byte, chars string) []byte {
	end := len(b)
	for end > 0 {
		hit := false
		for i := 0; i < len(chars); i++ {
			if b[end-1] == chars[i] {
				hit = true
				break
			}
		}
		if !hit {
			break
		}
		end--
	}
	return b[:end]
}

func hasEnclosedAlnumUTF8(b []byte) bool {
	for i := 0; i+1 < len(b); i++ {
		if b[i] == 0xe2 && b[i+1] == 0x93 {
			return true
		}
	}
	return false
}

func hasHostDotOrIdeographicStop(host []byte) bool {
	if dot := findLastByte(host, '.'); dot > 0 && dot+2 < len(host) {
		return true
	}
	if len(host) >= 6 {
		for i := 0; i+2 < len(host); i++ {
			b0, b1, b2 := host[i], host[i+1], host[i+2]
			if (b0 == 0xe3 && b1 == 0x80 && b2 == 0x82) ||
				(b0 == 0xef && ((b1 == 0xbc && b2 == 0x8e) || (b1 == 0xbd && b2 == 0xa1))) {
				return true
			}
		}
	}
	return false
}

func isInternalIPv6Authority(host []byte) bool {
	if len(host) == 0 || len(host) > 96 {
		return false
	}
	if pct := findByte(host, '%'); pct > 0 {
		host = host[:pct]
	}
	addr, err := netip.ParseAddr(unsafe.String(unsafe.SliceData(host), len(host)))
	if err != nil || !addr.Is6() {
		return false
	}
	if addr.Is4In6() {
		v4 := addr.As4()
		return isInternalOrSpecialIPv4(binary.BigEndian.Uint32(v4[:]))
	}
	return addr.IsLoopback() || addr.IsUnspecified() || addr.IsPrivate() || addr.IsLinkLocalUnicast()
}

func isInternalOrSpecialIPv4(ip uint32) bool {
	a := (ip >> 24) & 0xff
	b := (ip >> 16) & 0xff
	return a == 0 || a == 10 || a == 127 ||
		(a == 169 && b == 254) ||
		(a == 172 && b >= 16 && b <= 31) ||
		(a == 192 && b == 168) ||
		(a == 100 && b >= 64 && b <= 127)
}

func scoreObfuscatedNumericHost(host []byte) (ssrfRisk float32, obfPublicRedir float32) {
	if len(host) == 0 || len(host) > 64 {
		return 0, 0
	}
	var vals [4]uint64
	numLabels := 0
	hasHex := false
	hasOct := false
	start := 0
	for p := 0; p <= len(host); p++ {
		if p < len(host) && host[p] != '.' {
			continue
		}
		lbl := host[start:p]
		start = p + 1
		if len(lbl) == 0 || numLabels >= 4 {
			return 0, 0
		}
		var v uint64
		if len(lbl) >= 3 && lbl[0] == '0' && (lbl[1] == 'x' || lbl[1] == 'X') {
			hasHex = true
			for _, c := range lbl[2:] {
				var d uint64
				switch {
				case c >= '0' && c <= '9':
					d = uint64(c - '0')
				case c >= 'a' && c <= 'f':
					d = uint64(c-'a') + 10
				case c >= 'A' && c <= 'F':
					d = uint64(c-'A') + 10
				default:
					return 0, 0
				}
				v = (v << 4) | d
				if v > 0xffffffff {
					v = 0xffffffff
				}
			}
		} else if len(lbl) >= 2 && lbl[0] == '0' {
			hasOct = true
			isOctValid := true
			for _, c := range lbl[1:] {
				if c >= '0' && c <= '7' {
					v = (v << 3) | uint64(c-'0')
				} else if c == '8' || c == '9' {
					isOctValid = false
					break
				} else {
					return 0, 0
				}
				if v > 0xffffffff {
					v = 0xffffffff
				}
			}
			if !isOctValid {
				v = 0
				for _, c := range lbl {
					if c < '0' || c > '9' {
						return 0, 0
					}
					v = v*10 + uint64(c-'0')
					if v > 0xffffffff {
						v = 0xffffffff
					}
				}
			}
		} else {
			for _, c := range lbl {
				if c < '0' || c > '9' {
					return 0, 0
				}
				v = v*10 + uint64(c-'0')
				if v > 0xffffffff {
					v = 0xffffffff
				}
			}
		}
		vals[numLabels] = v
		numLabels++
	}

	var ip uint32
	switch numLabels {
	case 1:
		if !hasHex && !hasOct && vals[0] != 0 && vals[0] < 16777216 {
			return 0, 0
		}
		ip = uint32(vals[0] & 0xffffffff)
	case 2:
		ip = uint32(((vals[0] & 0xff) << 24) | (vals[1] & 0x00ffffff))
	case 3:
		ip = uint32(((vals[0] & 0xff) << 24) | ((vals[1] & 0xff) << 16) | (vals[2] & 0x0000ffff))
	case 4:
		ip = uint32(((vals[0] & 0xff) << 24) | ((vals[1] & 0xff) << 16) | ((vals[2] & 0xff) << 8) | (vals[3] & 0xff))
	default:
		return 0, 0
	}

	if hasHex || hasOct || numLabels < 4 || vals[0] > 255 || vals[1] > 255 || vals[2] > 255 || vals[3] > 255 {
		if isInternalOrSpecialIPv4(ip) {
			return 0.96, 0
		}
		if hasHex || hasOct || numLabels == 1 || vals[0] > 255 || vals[1] > 255 || vals[2] > 255 || vals[3] > 255 {
			return 0, 0.92
		}
		return 0, 0
	}
	a, b, c, d := (ip>>24)&0xff, (ip>>16)&0xff, (ip>>8)&0xff, ip&0xff
	if a == 0 || (a == 169 && b == 254) || (a == 100 && b == 100 && c == 100 && d == 200) {
		return 0.95, 0
	}
	if a == 127 || a == 10 || (a == 192 && b == 168) || (a == 172 && b >= 16 && b <= 31) {
		return 0.86, 0
	}
	return 0, 0
}

func evalOpenRedirFromScratch(sc *ragel.Scratch, tr ragel.TrackKind, hasCanary bool, eng *payloadRulesEngine) float32 {
	if hasCanary {
		return float32(sc.TrackReg(tr, eng.regs.ctxOpenRedirWithCanaryScore)) * 0.01
	}
	return float32(sc.TrackReg(tr, eng.regs.ctxOpenRedirNoCanaryScore)) * 0.01
}
