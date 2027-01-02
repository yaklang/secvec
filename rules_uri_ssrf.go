package secvec

import (
	"encoding/binary"
	"math"
	"net/netip"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

type uriSSRFModule struct {
	spec *embedRulesSpec
}

func newURISSRFModule(spec *embedRulesSpec) ragel.Module {
	return &uriSSRFModule{spec: spec}
}

func (m *uriSSRFModule) Name() string { return "uri_ssrf" }

var (
	authoritySyntax *ragel.AuthorityPlan

	redirectTerms *ragel.CompactFieldPlan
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
	authoritySyntax = compileHostProjection([]miniMaskACPat{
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

	redirectTerms = compileRedirectTerms(redirPats)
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
		ciLitGroup(b, "gopher://", "dict://", "phar://", "expect://", "tftp://", "file:///"),
	))

	wordByteMask := ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
	openAuthPrevMask := ragel.BuildByteSetMask("=\"' \t<(")

	const uriAuthCaptureSlots = 32
	first := b.Reg("uri_authority_end")
	for i := 1; i < uriAuthCaptureSlots; i++ {
		b.Reg("uri_authority_end_slot")
	}
	count := b.Reg("uri_authority_count")
	m.spec.regs.uriAuthorityEnd = first
	m.spec.regs.uriAuthorityCount = count
	subs.uriAuth = b.RegisterTrackState("uri_auth_lex", true, func() ragel.TrackState {
		return &uriAuthTrackState{spec: m.spec, first: first, count: count}
	})
	subs.uriRedir = b.RegisterTrackState("uri_redir_lex", true, func() ragel.TrackState {
		return &uriRedirTrackState{spec: m.spec}
	})

	// Capture up to uriAuthCaptureSlots separator offsets natively in C99
	// registers without yielding to Go. Overflowing tracks and backslash seeds
	// drain the captured window in exact action order before continuing.
	observe := func(seed bool) func(*ragel.ActionCtx) {
		return func(ctx *ragel.ActionCtx) {
			u := ctx.TrackState(subs.uriAuth).(*uriAuthTrackState)
			u.pending(ctx)
			u.begin(ctx, ctx.MatchEnd(), seed)
		}
	}
	// Capture up to uriAuthCaptureSlots separator offsets natively in C99
	// registers without yielding to Go. "http:\\", "http:/\\", "https:\\",
	// and "https:/\\" all end with '\\', whereas "://" and "//" never do,
	// so pending() recovers seed=true cleanly from TrackByteAt(end-1).
	b.CaptureEndsOrCall(first, count, uriAuthCaptureSlots, b.GuardPrevInSet(wordByteMask, b.Lit("://")), observe(false))
	b.CaptureEndsOrCall(first, count, uriAuthCaptureSlots, b.GuardPrevBoundary(openAuthPrevMask, b.Lit("//")), observe(false))
	b.CaptureEndsOrCall(first, count, uriAuthCaptureSlots, ciLitGroup(b, "http:\\", "http:/\\", "https:\\", "https:/\\"), observe(true))
}

const (
	authLocal ragel.Class = 1 << (uriACBitOctal + 1 + iota)
	authReserved
	authWide
	authWrapped
	authRoot
)

func compileHostProjection(names []miniMaskACPat) *ragel.AuthorityPlan {
	s := ragel.AuthoritySpec{
		Stops: "/?#\"')},;", BracketStops: "\"'<>",
		Labels: fieldplan.CompileBoundedWireForms(1024, "[1-9][0-9]{0,62}(?:\\.[a-z]{1,63})+\\.[a-z]{2,63}"),
	}
	add := func(class ragel.Class, mode ragel.WordMatch, ts ...string) {
		for _, t := range ts {
			s.Words = append(s.Words, ragel.Word{ID: ragel.WordID(len(s.Words) + 1), Text: t, Class: class, Match: mode, FoldASCII: true})
		}
	}
	for _, t := range names {
		add(ragel.Class(1)<<t.bit, ragel.WordContains, t.lit)
	}
	add(authLocal, ragel.WordExact, "localhost", "ip6-loopback")
	add(authReserved, ragel.WordSuffix, ".nip.io", ".sslip.io", ".xip.io", ".localtest.me", ".lvh.me", ".vcap.me", ".localhost", ".svc.cluster.local", ".cluster.local", ".internal")
	add(authReserved, ragel.WordExact, "metadata.goog", "metadata.google.internal", "100.100.100.200")
	add(authWrapped, ragel.WordContains, "\xe2\x93")
	add(authWide, ragel.WordContains, "。", "．", "｡")
	add(authRoot, ragel.WordContains, redirRootHost)
	p, err := ragel.CompileAuthority(s)
	if err != nil {
		panic(err)
	}
	return p
}

type uriAuthTrackState struct {
	// Only the bounded host spelling is retained on the track. No input is borrowed.
	spelling     [256]byte
	first        ragel.RegID
	count        ragel.RegID
	spec         *embedRulesSpec
	drained      int
	start        int
	active, seed bool
	direct       bool
	qualified    bool
}

func (u *uriAuthTrackState) Reset() {
	u.drained = 0
	u.start = 0
	u.active, u.seed = false, false
	u.direct, u.qualified = false, false
}

func (u *uriAuthTrackState) EOFOnly() bool                    { return true }
func (u *uriAuthTrackState) Step(*ragel.ActionCtx, byte) bool { return false }

func (u *uriAuthTrackState) pending(ctx *ragel.ActionCtx) {
	cnt := int(ctx.Reg(u.count))
	for u.drained < cnt {
		end := int(ctx.Reg(u.first + ragel.RegID(u.drained)))
		u.drained++
		if end > 0 {
			b, ok := ctx.TrackByteAt(end - 1)
			u.begin(ctx, end, ok && b == '\\')
		}
	}
}
func (u *uriAuthTrackState) begin(ctx *ragel.ActionCtx, end int, seed bool) {
	live := u.active && u.consume(ctx, end-1)
	u.start = end
	u.active = true
	u.direct, u.qualified = false, false
	if live {
		u.start--
	}
	u.seed = seed
}

func (u *uriAuthTrackState) consume(ctx *ragel.ActionCtx, end int) bool {
	u.active = false
	storage := &u.spelling
	f := authoritySyntax.ReadTrackSpan(ctx, u.start, max(u.start, end), storage[:], u.seed)
	if f.Abandoned {
		return false
	}
	// A complete authority terminated by a literal slash or EOF is also
	// the leading reference head when its origin and the scheme agree.
	// Bracketed addresses may contain a slash inside the brackets. A
	// literal-path projection has an independent cut in that case.
	if !f.Seed && f.RawStart == 0 && f.Status == 0 && !f.Angle && f.Host == 0 && f.End > 0 &&
		storage[0] != '[' && f.Terms&authRoot == 0 && (!f.Stopped || f.Stop == '/') {
		u.direct = true
		u.qualified = f.Stopped && f.End > 3 && dottedAuthority(f, 0)
	}
	ssrf, redirect := authorityScores(f, storage[:f.End])
	if ssrf > 0 {
		ctx.SetRegMax(u.spec.regs.obfSSRFRisk, int32(math.Round(float64(ssrf)*100)))
	}
	if redirect > 0 {
		ctx.SetRegMax(u.spec.regs.obfRedirRisk, int32(math.Round(float64(redirect)*100)))
	}
	return !f.Stopped
}

func (u *uriAuthTrackState) OnEOF(ctx *ragel.ActionCtx) {
	u.pending(ctx)
	if u.active {
		u.consume(ctx, ctx.TrackLen())
	}
}

func dottedAuthority(f ragel.AuthorityFacts, start int) bool {
	return f.LastDot > start && f.LastDot+2 < f.End || f.End-start >= 6 && f.Terms&authWide != 0
}

func authorityScores(f ragel.AuthorityFacts, b []byte) (ssrf, redir float32) {
	if len(b) == 0 || f.Abandoned {
		return 0, 0
	}
	if f.Backslash {
		hits := f.Terms & (1<<uriACBitInternal | 1<<uriACBitOctal)
		if f.Seed && f.Leading == 2 && !f.Angle && f.Seen < 256 && f.Labels != 0 {
			hits &^= 1 << uriACBitOctal
		}
		if hits != 0 {
			ssrf = 0.92
		} else if f.End-f.Leading >= 3 && b[f.Leading] != '*' && dottedAuthority(f, f.Leading) {
			redir = 0.92
		}
	}
	if f.Host >= len(b) {
		return
	}
	if b[f.Host] == '[' {
		if f.Close > f.Host+1 && isInternalIPv6Authority(b[f.Host+1:f.Close]) {
			return 0.96, redir
		}
		return 0, redir
	}
	if f.NameEnd <= f.Host {
		return
	}
	if f.Name&authLocal != 0 {
		return maxF32(0.86, ssrf), redir
	}
	if f.Name&(authReserved|authWrapped) != 0 {
		return 0.95, redir
	}
	if f.NameEnd-f.Host <= 64 {
		a, d := scoreHostNumbers(f.Numbers)
		return maxF32(a, ssrf), maxF32(d, redir)
	}
	return
}

type uriRedirTrackState struct {
	spec          *embedRulesSpec
	buf           [512]byte
	n             int
	trimSpaces    int
	tags          uint16
	split         int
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
	u.tags = 0
	u.split = -1
	u.redirPathAuth = false
	u.strongMatch = false
	u.rkMatch = false
	u.anyMatch = false
	u.ambigMatch = false
	u.rootMatch = false
}

func (u *uriRedirTrackState) Step(_ *ragel.ActionCtx, _ byte) bool { return false }
func (u *uriRedirTrackState) EOFOnly() bool                        { return true }
func (u *uriRedirTrackState) read(tb []byte) bool {
	return u.project(tb, nil)
}
func (u *uriRedirTrackState) project(tb []byte, index *ragel.FieldPositions) bool {
	r := redirectTerms.StartIndexed(u.buf[:], index)
	r.Feed(tb, true)
	return u.commitFacts(r.Facts())
}
func (u *uriRedirTrackState) projectTrack(ctx *ragel.ActionCtx, from, to int, index *ragel.FieldPositions) bool {
	return u.commitFacts(redirectTerms.EvalTrackRange(ctx, from, to, u.buf[:], index))
}
func (u *uriRedirTrackState) commitFacts(x ragel.CompactFieldFacts) bool {
	if x.Status != 0 || x.End < 6 {
		return false
	}
	u.n = x.End
	u.trimSpaces = x.Count
	u.tags = x.Tags
	u.split = x.Split
	u.redirPathAuth = x.BeforeSplit&(1<<redirBitAuthCue) != 0
	u.strongMatch = x.Classes&(1<<redirBitStrongKey) != 0
	u.rkMatch = x.Classes&(1<<redirBitRKKey) != 0
	u.anyMatch = x.Classes&(1<<redirBitAnyKey) != 0
	u.ambigMatch = x.Classes&(1<<redirBitAmbigKey) != 0
	u.rootMatch = x.Classes&(1<<redirBitRootInteract) != 0
	return true
}

// Only completed track envelopes can exclude a spelling before
// activating the localized grammar. Missing facts request all projections.
func redirectInput(ctx *ragel.ActionCtx, capacity int) (int, int, uint64) {
	from, to := 0, ctx.TrackLen()
	t, mask, known := ctx.TrackEnvelope()
	low := ^uint64(0)
	if mask != nil && mask[0] != 0 {
		low = mask[0]
	}
	if known {
		if t.TrimSpaces > 2 || t.TrimNewlines > 0 {
			return 0, 0, low
		}
		from, to = t.FirstNonWS, t.LastNonWS+1
		// No three blanks can be interior. Runs long enough to collapse
		// must therefore include a tab, vertical tab or form feed.
		if to-from > capacity && low&(1<<'\t'|1<<'\v'|1<<'\f') == 0 {
			return 0, 0, low
		}
		if low&(1<<'?'|1<<'=') == 0 && t.FirstByte != '/' && t.FirstByte|32 != 'h' {
			return 0, 0, low
		}
	}
	return from, to, low
}

// A simple HTTP prefix has already been accepted by the prefix machine
// and its authority was closed by the preceding track observer. The same
// committed spelling can satisfy the short reference rules. A pending or
// different view never provides negative evidence for a key or suffix.
func (u *uriRedirTrackState) useLeadingAuthority(ctx *ragel.ActionCtx, spanLen int, low uint64) bool {
	f := &u.spec.flags
	const ws = 1<<' ' | 1<<'\t' | 1<<'\r' | 1<<'\n' | 1<<'\v' | 1<<'\f'
	if spanLen != ctx.TrackLen() || spanLen > len(u.buf) || low&ws != 0 ||
		!ctx.Flag(f.uriSchemeHTTP) || ctx.Flag(f.openRedirHint) || ctx.Flag(f.redirQueryProto) {
		return false
	}
	if low&(1<<'=') != 0 {
		marks, ok := ctx.Scratch().LiteralFacts(ctx.Track())
		if !ok || marks&(1<<factReferenceJoin) != 0 {
			return false
		}
	}
	first := int(ctx.Reg(u.spec.regs.uriAuthorityEnd))
	if first != 7 && first != 8 {
		return false
	}
	a := ctx.TrackState(u.spec.subs.uriAuth).(*uriAuthTrackState)
	if !a.direct || a.start != first {
		return false
	}
	// No delimiters can precede the first network slash. The bare
	// userinfo and redundant-separator branches cannot fire on this span.
	if low&(1<<'<'|1<<'>'|1<<'\''|1<<'"') == 0 {
		if ctx.Flag(f.docConfigSlug) && !ctx.Flag(f.docSlugCritTarget) {
			ctx.SetFlag(f.publicDocConfigSlugURL)
		}
		if a.qualified && spanLen >= 12 && spanLen <= 384 {
			ctx.SetFlag(f.cleanDangerRedirCandidate)
		}
	}
	return true
}

func (u *uriRedirTrackState) evalDestProofEOF(ctx *ragel.ActionCtx) bool {
	f := &u.spec.flags
	r := &u.spec.regs
	st := ctx.Stats()
	n := ctx.TrackLen()
	mask := &st.RawByteMask
	if ctx.Track() == ragel.TrackDecoded {
		mask = &st.NormByteMask
	}
	mayBeRedir := urlAuthDestCandidate(ctx, u.spec, ctx.Track(), st) || ctx.Flag(f.redirEndpointCue)
	isCleartextLead := ctx.Reg(r.uriAuthorityEnd) == 7 && ctx.Flag(f.uriSchemeHTTP)
	if (!mayBeRedir && !isCleartextLead) || st.HasFences || n < 6 || n > maxProofBytes {
		return false
	}
	full := ctx.Lookbehind(maxProofBytes)
	if len(full) != n {
		return false
	}
	if !mayBeRedir {
		if info := externalDestDomainInfo(full); info != 0 {
			ctx.SetReg(r.uriDestDomain, info)
		}
		return false
	}
	if (maskHas(mask, '\\') || mask[0]&(1<<'\t'|1<<'\n'|1<<'\r'|1<<0x1b) != 0 || mask[2]|mask[3] != 0) && n >= 8 {
		if p := concealedEndpoint(full); p.family != "" {
			if beh := scalarBehCode(p.family); beh != 0 {
				ctx.SetReg(r.scalarProofBehavior, beh)
				ctx.SetFlag(f.scalarProofHit)
				return true
			}
		}
	}
	if p := destinationProof(full, incidentalDestination, nil); p.family != "" {
		if p.family == ClassOpenRedirect {
			flags := navNoSameOriginFlag(p.chain, full)
			if p.chain == "protocol_relative" || p.chain == "protocol_relative_redirect" || p.chain == "relative_authority" {
				flags |= 0x100
				if !isStaticResourceTailStream(full) {
					flags |= 0x400
				}
			}
			ctx.SetReg(r.scalarNavBehavior, scalarBehOpenRedirect|flags)
			ctx.SetFlag(f.scalarProofHit)
		} else if beh := scalarBehCode(p.family); beh != 0 {
			ctx.SetReg(r.scalarProofBehavior, beh)
			ctx.SetFlag(f.scalarProofHit)
		}
	} else if p := destinationProof(full, navigationDestination, nil); p.family != "" {
		if beh := scalarBehCode(p.family); beh != 0 {
			flags := int32(0x100)
			if p.family == ClassOpenRedirect {
				flags |= navNoSameOriginFlag(p.chain, full)
				if p.chain == "scheme_boundary" {
					flags |= 0x200
				} else if (p.chain == "protocol_relative" || p.chain == "protocol_relative_redirect" || p.chain == "relative_authority") && !isStaticResourceTailStream(full) {
					flags |= 0x400
				}
			}
			ctx.SetReg(r.scalarNavBehavior, beh|flags)
			ctx.SetFlag(f.scalarProofHit)
		}
	} else if info := externalDestDomainInfo(full); info != 0 {
		ctx.SetReg(r.uriDestDomain, info)
	}
	return false
}

func (u *uriRedirTrackState) OnEOF(ctx *ragel.ActionCtx) {
	f := &u.spec.flags
	if !ctx.Flag(f.urlAuthCue) && !ctx.Flag(f.openRedirHint) {
		return
	}
	from, to, low := redirectInput(ctx, len(u.buf))
	spanLen := to - from
	const trim = 1<<' ' | 1<<'\t' | 1<<'\n' | 1<<'\v' | 1<<'\f' | 1<<'\r'
	// scalarStream runs immediately after uriRedir on every urlAuthCue track
	// (TrackRaw / TrackDecoded, <=maxProofBytes) and evaluates a strict superset
	// of evalDestProofEOF (concealedEndpoint, destinationProof, externalDestDomainInfo).
	scalarHandlesDest := ctx.Track() != ragel.TrackBase64 && ctx.Flag(f.urlAuthCue) &&
		ctx.TrackLen() <= maxProofBytes &&
		!ctx.Flag(f.ssTrigSettings) && !ctx.Flag(f.ssTrigReqRec) &&
		!ctx.Flag(f.ssTrigUpload) && !ctx.Flag(f.ssTrigXML) &&
		!ctx.Flag(f.ssTrigJSON) && !ctx.Flag(f.ssTrigHPP)
	if !urlAuthDestCandidate(ctx, u.spec, ctx.Track(), ctx.Stats()) && u.useLeadingAuthority(ctx, spanLen, low) {
		if !scalarHandlesDest && ctx.Track() != ragel.TrackBase64 && ctx.Reg(u.spec.regs.uriAuthorityEnd) == 7 && ctx.Flag(f.uriSchemeHTTP) {
			u.evalDestProofEOF(ctx)
		}
		return
	}
	var index ragel.FieldPositions
	if spanLen < 6 || spanLen > len(u.buf) && low&trim == 0 || !u.projectTrack(ctx, from, to, &index) {
		if !scalarHandlesDest && ctx.Track() != ragel.TrackBase64 && ctx.Reg(u.spec.regs.scalarNavBehavior) == 0 && ctx.Reg(u.spec.regs.scalarProofBehavior) == 0 {
			u.evalDestProofEOF(ctx)
		}
		return
	}
	s := u.buf[:u.n]
	r := &u.spec.regs

	if u.redirPathAuth {
		ctx.SetFlag(f.redirPathAuthCue)
	}

	scheme := redirectSchemeEnd(&index, 0, len(s))
	if ctx.Flag(f.docConfigSlug) && !ctx.Flag(f.docSlugCritTarget) &&
		scheme >= 0 &&
		u.tags&redirForbidSlug == 0 {
		ctx.SetFlag(f.publicDocConfigSlugURL)
	}

	// Absence on the full view also proves absence on any suffix,
	// including the value after key removal and trimming.
	const delimiters = 1<<' ' | 1<<'\n' | 1<<'\r' | 1<<'\'' | 1<<'"' | 1<<'<' | 1<<'>'
	simple := low&delimiters == 0
	// Check dangerCheckCleanForRedir structural URI condition
	isCleanRedir := u.n >= 12 && u.n <= 384 && u.trimSpaces == 0 && (simple || u.tags&redirForbidTarget == 0) && cleanRedirectHost(&index, s, scheme)
	if isCleanRedir {
		ctx.SetFlag(f.cleanDangerRedirCandidate)
	}
	if ctx.Track() != ragel.TrackBase64 && ctx.Reg(r.scalarNavBehavior) == 0 && ctx.Reg(r.scalarProofBehavior) == 0 {
		needConcealedEarly := false
		if scalarHandlesDest {
			st := ctx.Stats()
			m := &st.RawByteMask
			if ctx.Track() == ragel.TrackDecoded {
				m = &st.NormByteMask
			}
			needConcealedEarly = maskHas(m, '\\') || m[0]&(1<<'\t'|1<<'\n'|1<<'\r'|1<<0x1b) != 0 || m[2]|m[3] != 0
		}
		if (!scalarHandlesDest || needConcealedEarly) && u.evalDestProofEOF(ctx) {
			return
		}
	}

	// 1. Bare OpenRedirect score (0 or 92)
	if score := u.bareScore(&index, s, simple, ctx.Flag(f.oastCanaryHost)); score > 0 {
		ctx.SetRegMax(r.bareOpenRedirScore, score)
	}

	// 2. Contextual OpenRedirect scores (with and without OAST canary)
	if u.n >= 10 && s[0] != '#' && s[0] != '>' && !ctx.Flag(f.redirBlockCue) {
		rootAt := index.Last(0, u.n, urlRoot)
		rootInteract := rootAt >= 0 && index.Skip(rootAt+1, u.n, urlSlash|urlQuestion|urlHash) == u.n
		queryProtoHit := ctx.Flag(f.redirQueryProto) && (s[0] == '/' || u.split > 0) &&
			u.tags&redirForbidQuery == 0

		if rootInteract || queryProtoHit || u.rootMatch || u.strongMatch {
			ctx.SetRegMax(r.ctxOpenRedirNoCanaryScore, 94)
			ctx.SetRegMax(r.ctxOpenRedirWithCanaryScore, 94)
			return
		}
		isOAuth2 := scheme >= 0 && ctx.Flag(f.redirOAuth2)
		if !isOAuth2 && u.redirPathAuth && u.rkMatch {
			ctx.SetRegMax(r.ctxOpenRedirNoCanaryScore, 94)
		}
		isEndpointOrCanary := ctx.Flag(f.trailingRootInteract) || ctx.Flag(f.redirEndpointCue)
		if u.anyMatch || (isEndpointOrCanary && u.ambigMatch) || (!isOAuth2 && u.redirPathAuth && u.rkMatch) {
			ctx.SetRegMax(r.ctxOpenRedirWithCanaryScore, 94)
		}
	}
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

	return scoreHostNumbers(ragel.ParseIPv4Numbers(host))
}
func scoreHostNumbers(f ragel.IPv4Numbers) (ssrfRisk float32, obfPublicRedir float32) {
	if f.Status&ragel.Invalid != 0 || f.Count == 0 {
		return 0, 0
	}
	vals, numLabels, hasHex, hasOct := f.Parts, f.Count, f.Hex, f.LeadingZero
	if numLabels == 1 && !hasHex && !hasOct && vals[0] != 0 && vals[0] < 16777216 {
		return 0, 0
	}
	// This legacy score consumes the saturated projection. Wire admission
	// independently requires each component to fit its actual width.
	ip, _ := f.Packed()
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
