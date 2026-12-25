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

const redirRootHost = "interact.sh"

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
		"=http://" + redirRootHost, "=https://" + redirRootHost,
		"=http://www." + redirRootHost, "=https://www." + redirRootHost,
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
	compileRedirectCues(redirPats)
}

// The EOF observer only needs path cues, keys followed by a URL and
// root targets. Match the cues exactly with Shift-And. A key separator
// or a complete host suffix can then ask the original AC for all outputs
// at that position. OAST and callback labels still use the full AC.
var redirCues struct {
	table [256]struct {
		accept       uint64
		lower        byte
		beforeKeyEnd bool
	}
	starts, ends, root  uint64
	keyWidth, rootWidth int
}

func compileRedirectCues(pats []miniMaskACPat) {
	c := &redirCues
	// Only built-in literals consume positions. Each start bit is injected
	// on every step, so adjacent words need no intervening sentinel.
	var cursor uint64 = 1
	add := func(lit string) uint64 {
		c.starts |= cursor
		var end uint64
		for i := 0; i < len(lit); i++ {
			if cursor == 0 {
				panic("secvec: redirect cues exceed 64 positions")
			}
			c.table[toLowerASCII(lit[i])].accept |= cursor
			end = cursor
			cursor <<= 1
		}
		c.ends |= end
		return end
	}
	add("?")
	add("=")
	c.root = add(redirRootHost)
	for _, pat := range pats {
		switch pat.bit {
		case redirBitAuthCue:
			add(pat.lit)
		case redirBitRootInteract:
			c.rootWidth = max(c.rootWidth, len(pat.lit))
		case redirBitStrongKey, redirBitAnyKey, redirBitAmbigKey, redirBitRKKey:
			c.table[toLowerASCII(pat.lit[len(pat.lit)-2])].beforeKeyEnd = true
			c.keyWidth = max(c.keyWidth, len(pat.lit))
		}
	}
	for i := range c.table {
		b := toLowerASCII(byte(i))
		c.table[i].lower = b
		c.table[i].accept = c.table[b].accept
		c.table[i].beforeKeyEnd = c.table[b].beforeKeyEnd
	}
}

// Only a literal ending here can contribute. Starting at the longest
// possible suffix preserves shorter, overlapping outputs as well.
func redirectWindowOutput(s []byte, width int) (out uint64) {
	var state uint16
	for _, b := range s[max(0, len(s)-width):] {
		state, out, _ = uriRedirAC.step(state, b)
	}
	return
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

	first := b.Reg("uri_authority_end")
	m.spec.regs.uriAuthorityEnd = first
	subs.uriAuth = b.RegisterTrackState("uri_auth_lex", true, func() ragel.TrackState {
		return &uriAuthTrackState{spec: m.spec, first: first}
	})
	subs.uriRedir = b.RegisterTrackState("uri_redir_lex", true, func() ragel.TrackState {
		return &uriRedirTrackState{spec: m.spec}
	})

	// The register stores one separator per track. Multiple separators
	// need the preceding span closed in action order. Older versions of
	// minirehs call the same observer on every match.
	observe := func(ctx *ragel.ActionCtx) {
		u := ctx.TrackState(subs.uriAuth).(*uriAuthTrackState)
		u.pending(ctx)
		u.begin(ctx, ctx.MatchEnd())
	}
	capture, ok := any(b).(interface {
		CaptureEndOrCall(ragel.RegID, ragel.Expr, ragel.ActionFunc)
	})
	for _, expr := range []ragel.Expr{
		b.GuardPrevInSet(wordByteMask, b.Lit("://")),
		ciLitGroupNoGate(b, "http:\\", "http:/\\", "https:\\", "https:/\\"),
		b.GuardPrevBoundary(openAuthPrevMask, b.Lit("//")),
	} {
		if ok {
			capture.CaptureEndOrCall(first, expr, observe)
		} else {
			b.OnMatch(expr, observe)
		}
	}
}

// ==================== Dormant Authority Lexer (classifyObfuscatedURLHost) ====================

type uriAuthTrackState struct {
	first        ragel.RegID
	start        int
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
	u.start = 0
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

func (u *uriAuthTrackState) EOFOnly() bool                    { return true }
func (u *uriAuthTrackState) Step(*ragel.ActionCtx, byte) bool { return false }

func (u *uriAuthTrackState) take(ctx *ragel.ActionCtx, b byte) bool {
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

func (u *uriAuthTrackState) pending(ctx *ragel.ActionCtx) {
	if end := ctx.Reg(u.first); !u.active && end > 0 {
		u.begin(ctx, int(end))
	}
}

// A match action runs before the current byte steps the previous
// active mask. A still-live span therefore passes the terminal byte
// (notably a backslash) on to the new authority.
func (u *uriAuthTrackState) begin(ctx *ragel.ActionCtx, end int) {
	live := u.active && u.consume(ctx, end-1)
	u.Reset()
	u.active = true
	u.start = end
	if live {
		u.start--
	}
	// The boundary guard for bare // excludes a preceding colon.
	b := ctx.TrackBytes()
	if b[end-1] == '\\' {
		u.seedBackslash()
	} else if end >= 3 && b[end-3] == ':' {
		u.sawProtoSep = true
	}
}

func (u *uriAuthTrackState) consume(ctx *ragel.ActionCtx, end int) bool {
	track := ctx.TrackBytes()
	for i := u.start; i < end; i++ {
		if !u.take(ctx, track[i]) {
			return false
		}
	}
	u.finish(ctx)
	return true
}

func (u *uriAuthTrackState) OnEOF(ctx *ragel.ActionCtx) {
	u.pending(ctx)
	if u.active {
		u.consume(ctx, len(ctx.TrackBytes()))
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
	spec          *embedRulesSpec
	buf           [512]byte
	n             int
	trimSpaces    int
	redirPathAuth bool
	strongMatch   bool
	rkMatch       bool
	anyMatch      bool
	ambigMatch    bool
	rootMatch     bool
}

func (u *uriRedirTrackState) Reset() {
	u.n = 0
	u.trimSpaces = 0
	u.redirPathAuth = false
	u.strongMatch = false
	u.rkMatch = false
	u.anyMatch = false
	u.ambigMatch = false
	u.rootMatch = false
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

// The terminal '=' fixes the key class. Keep each class's historical
// boundary offsets, even when more than one class ends here.
func redirKeyBoundary(before []byte, q int, queryOnly, compound bool, lengths ...int) bool {
	for _, n := range lengths {
		start := len(before) - n
		if start < 0 || queryOnly && (q < 0 || start <= q) {
			continue
		}
		if start == 0 {
			return true
		}
		b := before[start-1]
		if b == '?' || b == '&' || b == ';' || compound && (b == '_' || b == '-') {
			return true
		}
	}
	return false
}

// At most eight bytes are needed. A relaxed key binds at the colon,
// a strict one still requires both slashes. No accepted prefix can
// cross whitespace, so the unconsumed track is the exact lookahead.
func (u *uriRedirTrackState) bindKey(before, value []byte, q int) {
	// Even a one-character key has a byte before the terminal equals.
	if len(value) < 2 || len(before) < 2 || !redirCues.table[before[len(before)-2]].beforeKeyEnd {
		return
	}
	strict := false
	if value[0] == '/' && (value[1] == '/' || value[1] == '\\') {
		strict = true
	} else {
		var n int
		if httpHasPrefixFold(value, "http:") {
			n = 5
		} else if httpHasPrefixFold(value, "https:") {
			n = 6
		} else {
			return
		}
		strict = len(value) >= n+2 && value[n] == '/' && value[n+1] == '/'
	}
	out := redirectWindowOutput(before, redirCues.keyWidth)
	if out&(1<<redirBitStrongKey) != 0 && redirKeyBoundary(before, q, false, false, 12, 13, 10, 11, 9, 8, 5) {
		u.strongMatch = true
	}
	if strict && out&(1<<redirBitRKKey) != 0 && redirKeyBoundary(before, q, true, false, 9, 7, 4, 5) {
		u.rkMatch = true
	}
	if out&(1<<redirBitAnyKey) != 0 && redirKeyBoundary(before, q, false, true, 13, 9, 7, 5, 4, 3) {
		u.anyMatch = true
	}
	if out&(1<<redirBitAmbigKey) != 0 && redirKeyBoundary(before, q, false, false, 7, 5, 4, 2) {
		u.ambigMatch = true
	}
}

func (u *uriRedirTrackState) Step(_ *ragel.ActionCtx, _ byte) bool {
	return false
}

func (u *uriRedirTrackState) EOFOnly() bool { return true }

// Only interior blanks contribute to the completed track. For each run,
// retain the first 16 bytes. Each space and each
// line break still participates in the rejection test.
func (u *uriRedirTrackState) read(tb []byte) bool {
	for len(tb) > 0 && trimWSLUT[tb[0]] {
		tb = tb[1:]
	}
	for len(tb) > 0 && trimWSLUT[tb[len(tb)-1]] {
		tb = tb[:len(tb)-1]
	}
	if len(tb) < 6 {
		return false
	}
	run, q := 0, -1
	auth := false
	var suffix uint64
	for i, c := range tb {
		if trimWSLUT[c] {
			if c == '\n' || c == '\r' {
				return false
			}
			if c == ' ' {
				u.trimSpaces++
				if u.trimSpaces > 2 {
					return false
				}
			}
			if run == 16 {
				continue
			}
			run++
		} else {
			run = 0
		}
		if u.n >= len(u.buf) {
			return false
		}
		e := redirCues.table[c]
		b := e.lower
		u.buf[u.n] = b
		u.n++
		suffix = (suffix<<1 | redirCues.starts) & e.accept
		if suffix&redirCues.ends == 0 {
			continue
		}

		if b == '?' {
			if q < 0 {
				q = u.n - 1
				u.redirPathAuth = auth
			}
			continue
		}
		if b == '=' {
			u.bindKey(u.buf[:u.n], tb[i+1:], q)
			continue
		}
		if suffix&redirCues.root == 0 {
			auth = true
			continue
		}
		if u.rootMatch {
			continue
		}
		if i+1 < len(tb) {
			switch tb[i+1] {
			case '/', '?', '#', '&':
			default:
				continue
			}
		}
		u.rootMatch = redirectWindowOutput(u.buf[:u.n], redirCues.rootWidth)&(1<<redirBitRootInteract) != 0
	}
	return u.n >= 6
}

// The low word covers every separator used by readTrack. Fall back
// for missing morphology, a partial view or a different decoding track.
func redirectSymbols(ctx *ragel.ActionCtx, n int) uint64 {
	st := ctx.Stats()
	var low uint64
	switch ctx.Track() {
	case ragel.TrackRaw:
		if st.BytesTotal == n {
			low = st.RawByteMask[0]
		}
	case ragel.TrackDecoded:
		if st.HasDecoded && st.NormLen == n {
			low = st.NormByteMask[0]
		}
	}
	if low == 0 {
		return ^uint64(0)
	}
	return low
}

// Only a question mark can bind an authentication cue to a path.
// Every key and every root interaction contains '='. When neither
// delimiter nor a trim byte occurs, the track needs just the fold.
func (u *uriRedirTrackState) readTrack(tb []byte, low uint64) bool {
	const ws = 1<<' ' | 1<<'\t' | 1<<'\n' | 1<<'\v' | 1<<'\f' | 1<<'\r'
	if low&ws != 0 {
		if low&(1<<'\t'|1<<'\v'|1<<'\f') == 0 && len(tb) > len(u.buf)+2 {
			t := tb
			for len(t) > 0 && trimWSLUT[t[0]] {
				t = t[1:]
			}
			for len(t) > 0 && trimWSLUT[t[len(t)-1]] {
				t = t[:len(t)-1]
			}
			if len(t) > len(u.buf)+2 {
				return false
			}
		}
		return u.read(tb)
	}
	n := len(tb)
	if n < 6 || n > len(u.buf) {
		return false
	}
	if low&(1<<'?'|1<<'=') != 0 {
		return u.read(tb)
	}
	for i, b := range tb {
		u.buf[i] = asciiLowerLUT[b]
	}
	u.n = n
	return true
}

func (u *uriRedirTrackState) OnEOF(ctx *ragel.ActionCtx) {
	f := &u.spec.flags
	if !ctx.Flag(f.urlAuthCue) && !ctx.Flag(f.openRedirHint) {
		return
	}
	tb := ctx.TrackBytes()
	low := redirectSymbols(ctx, len(tb))
	if !u.readTrack(tb, low) {
		return
	}
	s := u.buf[:u.n]
	r := &u.spec.regs

	if u.redirPathAuth {
		ctx.SetFlag(f.redirPathAuthCue)
	}

	// Check isBenignPublicDocConfigSlugURL
	if ctx.Flag(f.docConfigSlug) && !ctx.Flag(f.docSlugCritTarget) &&
		(sliceHasPrefixASCII(s, "https://") || sliceHasPrefixASCII(s, "http://")) &&
		!ragel.HasAnyByteInSlice(s, &maskURISlugInvalid) {
		ctx.SetFlag(f.publicDocConfigSlugURL)
	}

	// Absence on the full view also proves absence on any suffix,
	// including the value after key removal and trimming.
	const delimiters = 1<<' ' | 1<<'\n' | 1<<'\r' | 1<<'\'' | 1<<'"' | 1<<'<' | 1<<'>'
	simple := low&delimiters == 0
	// Check dangerCheckCleanForRedir structural URI condition
	if u.n >= 12 && u.n <= 384 && u.trimSpaces == 0 && (simple || !u.specHasBadDangerChars(s)) {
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
	if score := u.evalBareOpenRedir(ctx, s, simple); score > 0 {
		ctx.SetRegMax(r.bareOpenRedirScore, score)
	}

	// 2. Contextual OpenRedirect scores (with and without OAST canary)
	if u.n >= 10 && s[0] != '#' && s[0] != '>' && !ctx.Flag(f.redirBlockCue) {
		sTrimTrail := trimRightSet(s, "/?#")
		rootInteract := sliceEqualASCII(sTrimTrail, "http://interact.sh") ||
			sliceEqualASCII(sTrimTrail, "https://interact.sh") ||
			sliceEqualASCII(sTrimTrail, "http://www.interact.sh") ||
			sliceEqualASCII(sTrimTrail, "https://www.interact.sh")
		queryProtoHit := ctx.Flag(f.redirQueryProto) && (s[0] == '/' || findByte(s, '?') > 0) &&
			!hasAnyRedirSpaceAngleParen(s)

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

func (u *uriRedirTrackState) evalBareOpenRedir(ctx *ragel.ActionCtx, orig []byte, simple bool) int32 {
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
	if !simple {
		// An angle is allowed only before the last '@'.
		angle := false
		for _, c := range s {
			switch c {
			case ' ', '\r', '\n', '\'', '"':
				return 0
			case '<', '>':
				angle = true
			case '@':
				angle = false
			}
		}
		if angle {
			return 0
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
	return fastFindByte(b, ch)
}

func findLastByte(b []byte, ch byte) int {
	return fastFindLastByte(b, ch)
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
