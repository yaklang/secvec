//go:build minirehs_regions

package secvec

import (
	"unicode"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Pure single-pass C99 passive cold-proof gate bits (packed into the same
// 64-bit passive flag word as fieldLexMask & httpScalarProofMask via ObserveMasks).
// Never alters ZeroDecisionEffects and eliminates Go-side rescans on benign fields.
const (
	cgBitConfigDir = iota
	cgBitWebConfig
	cgBitUploadExcerpt
	cgBitArchive
	cgBitArrow
	cgBitCSSOverlay
	cgBitFilterScalar
	cgBitReqRecord
	cgBitViewState
	cgBitHeaderDecl
	cgBitPctAmp
	cgBitFactoryTail
	cgBitWireYAML
	cgBitWireMagic
	cgBitPHPObj
)

var fieldColdGateMask = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(bit int, terms ...string) {
		for _, t := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: bit, Text: t})
		}
	}
	add(cgBitConfigDir,
		"php_value", "php_admin_value", "php_flag", "php_admin_flag",
		"sethandler", "forcetype", "addhandler", "addtype",
		"options", "errordocument",
		"setenv", "setenvif", "setenvifnocase",
		"rewritemap", "rewriterule",
		"auto_prepend_file", "auto_append_file", "allow_url_include",
	)
	add(cgBitWebConfig, "<configuration>", "web.config")
	add(cgBitUploadExcerpt,
		"content-disposition:", "filename*=", "filename*0", "boundary=",
		"filename=", "filename:",
		"mkcol /", "move /", "copy /", "proppatch /",
		"x-upload-path:", "x-target-path:", "x-file-name:", `"upload_dir"`, `"target_dir"`,
	)
	add(cgBitArchive, "pk\x03\x04", "pk\x01\x02", "ustar", "linkname=")
	add(cgBitArrow, "exposeinmainworld(", ".on(", ".handle(")
	add(cgBitCSSOverlay, "opacity")
	add(cgBitFilterScalar,
		`eval "return `, `eval 'return `, "redis.call(", "evalsha ",
		"script load ", "'; return ", "' || '1'=='1", "' || 1==1",
	)
	add(cgBitReqRecord,
		"get ", "head ", "post ", "put ", "delete ", "patch ", "options ",
		"move ", "copy ", "propfind ", "mkcol ", "trace ", "connect ",
		":method", "http/0.9",
		"transfer-encoding:", "content-length:", "authorization:", "destination:",
		"content-disposition:",
		"x-original-url:", "x-rewrite-url:", "x-forwarded-user:",
		"x-custom-ip-authorization:", "x-remote-user:", "x-authenticated-user:",
		"x-http-method-override:", "x-method-override:", "x-original-method:",
		"x-forwarded-host:",
	)
	add(cgBitViewState, "/wep", "/wey")
	add(cgBitHeaderDecl,
		"set-cookie", "location", "content-length", "transfer-encoding",
		"x-injected", "x-xss-protection", "access-control-allow-origin",
		"content-security-policy", "strict-transport-security", "www-authenticate",
		"content-type", "host", "x-forwarded-for", "x-forwarded-host", "x-real-ip",
		"cache-control", "refresh", "content-disposition", "authorization",
		"\nx-", "\rx-", "\xe2\x80\xa8x-", "\xe2\x80\xa9x-",
	)
	add(cgBitPctAmp, "%26")
	// The remaining prototype alternatives are already covered by
	// lexObjTmplDanger. Only long terms (16+ bytes) are added here.
	add(cgBitFactoryTail, "prototype.pollut", "javax.naming.initialcontext",
		"java.lang.runtime", "scriptenginemanager", "javax.el.elprocessor")
	add(cgBitWireYAML, "!!", "!ruby/")
	add(cgBitWireMagic, "eyj", "ro0ab", "h4si", "ejx", "tzo", "yto", "gasv", "bah")
	add(cgBitPHPObj,
		"o:0", "o:1", "o:2", "o:3", "o:4", "o:5", "o:6", "o:7", "o:8", "o:9", "o:+",
		"c:0", "c:1", "c:2", "c:3", "c:4", "c:5", "c:6", "c:7", "c:8", "c:9", "c:+",
	)
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

func outColdGateBits(out ragel.RegionOutput, tr ragel.TrackKind) (uint64, bool) {
	m, ok := out.Literals(tr).Mask(fieldColdGateMask)
	if !ok {
		return 0, false
	}
	return m[0], true
}

func outScalarProofBits(out ragel.RegionOutput, tr ragel.TrackKind) (uint64, bool) {
	m, ok := out.Literals(tr).Mask(httpScalarProofMask)
	if !ok {
		return 0, false
	}
	return m[0], true
}

// Standalone wire-format union dictionary (matched explicitly after wire
// container selection; intentionally NOT registered in ObserveMasks to keep ac16 lean).
const (
	wfGateJavaDanger = iota
	wfGateJavaBenign
	wfGateDotNetDanger
	wfGateDotNetBenign
	wfGateYAMLExpr0
	wfGateYAMLExpr1
	wfGateProto0
	wfGateProto1
)

var fieldWireGateMask = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(bit int, terms ...string) {
		for _, t := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: bit, Text: t})
		}
	}
	add(wfGateJavaDanger,
		"invokertransformer", "chainedtransformer", "constanttransformer", "annotationinvocationhandler",
		"badattributevalueexpexception", "templatesimpl", "jdbcrosetimpl", "jdbcrowsetimpl",
		"com.sun.rowset.", "org.apache.commons.collections", "org.apache.commons.beanutils",
		"beancomparator", "org.apache.xalan.", "javax.management.",
		"java.lang.runtime", "java.lang.processbuilder", "javax.script.scriptengine",
		"org.springframework.beans.", "org.springframework.context.", "com.mchange.v2.",
		"com.caucho.", "com.zaxxer.hikari.", "ysoserial", "bcel.util.classloader", "jndidatasourcefactory", "rmi.server.",
		"remoteobjectinvocationhandler", "dgcimpl_stub", "unicastref", "priorityqueue",
	)
	add(wfGateJavaBenign,
		"java.lang.string", "java.lang.integer", "java.lang.long", "java.lang.boolean",
		"java.lang.double", "java.lang.object", "java.util.arraylist", "java.util.hashmap",
		"java.util.linkedhashmap", "java.util.linkedlist", "java.util.date", "java.util.uuid",
		"java.util.locale", "java.math.bigdecimal", "java.time.", "com.example.", "org.example.",
		"org.apache.commons.pool2.", "com.acme.", "poolconfig",
	)
	add(wfGateDotNetDanger,
		"objectdataprovider", "typeconfusedelegate", "windowsidentity", "activitysurrogateselector",
		"textformattingrunproperties", "expandedwrapper", "system.diagnostics.process",
		"system.web.ui.losformatter", "system.management.automation", "psobject",
		"assemblyinstaller", "xamlreader", "dataset", "datatable",
	)
	add(wfGateDotNetBenign,
		"system.string", "system.int32", "system.int64", "system.boolean", "system.guid",
		"system.datetime", "system.decimal", "system.collections.generic.list",
	)
	add(wfGateYAMLExpr0,
		"!!javax.", "!!java.", "!ruby/object:",
		"!!python/object", "!!python/name:",
		"!!com.sun.", "!!org.springframework.", "!!org.apache.",
	)
	add(wfGateYAMLExpr1,
		"${jndi:", "${java:", "${env:",
		"${sys:", "#{t(java.", "${t(java.",
		`\u0024{`, `\x24{`,
	)
	add(wfGateProto0,
		`"__proto__"`, `'__proto__'`, `.__proto__`,
		`__proto__[`, `__proto__.`,
		"constructor.prototype", "prototype.pollut", "class.module.classloader",
	)
	add(wfGateProto1,
		"javax.naming.initialcontext", "java.lang.runtime",
		"scriptenginemanager", "javax.el.elprocessor",
	)
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

var httpWirePHPObjMask = func() *ragel.LiteralMask {
	terms := []string{
		"o:0", "o:1", "o:2", "o:3", "o:4", "o:5", "o:6", "o:7", "o:8", "o:9", "o:+",
		"c:0", "c:1", "c:2", "c:3", "c:4", "c:5", "c:6", "c:7", "c:8", "c:9", "c:+",
	}
	spec := make([]ragel.LiteralBit, len(terms))
	for i, t := range terms {
		spec[i] = ragel.LiteralBit{Bit: 0, Text: t}
	}
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

var (
	httpPathAttrSplitTokens      = []string{`"; filename=`, `'; filename=`, `";filename=`, `';filename=`, "%22%3b%20filename%3d", "%22%3bfilename%3d"}
	httpPathMultibyteQuoteTokens = []string{"%bf%27", "%df%27", "%aa%27", "%bf'", "%df'", "\xbf'", "\xdf'"}
	httpPathPaddedDotTokens      = []string{" .", "\t.", "%20.", "%09."}
	httpPathNulEscTokens         = []string{"%00", "%2500", `\u0000`}
	httpPathSyntaxMask           = func() *ragel.LiteralMask {
		m, err := ragel.CompilePathSyntaxMask(
			[]string{"::$data", ":$data", "::$index_allocation"},
			httpPathNulEscTokens,
			httpPathAttrSplitTokens,
			httpPathMultibyteQuoteTokens,
			httpPathPaddedDotTokens,
		)
		if err != nil {
			panic(err)
		}
		return m
	}()
)

func outWireGateBits(out ragel.RegionOutput, tr ragel.TrackKind) (uint64, bool) {
	m, ok := out.Literals(tr).Mask(fieldWireGateMask)
	if !ok {
		return 0, false
	}
	return m[0], true
}

// scalarFoldAllowedLeadMask3 is the exact bitmask of UTF-8 lead bytes [0xc0..0xff]
// that have at least one mapped codepoint in scalarFoldPlan. Any input containing
// a byte >= 0xc0 outside this mask (e.g. CJK Han 0xe4..0xe9 or Latin-1 0xc3) is
// mathematically guaranteed to fail scalarFoldPlan.Apply with Invalid.
var scalarFoldAllowedLeadMask3 = compileScalarFoldLeadMask()

func compileScalarFoldLeadMask() uint64 {
	var m uint64
	mark := func(r rune) {
		var buf [4]byte
		if n := utf8.EncodeRune(buf[:], r); n >= 2 && buf[0] >= 0xc0 {
			m |= uint64(1) << (buf[0] - 192)
		}
	}
	markRange := func(lo, hi rune) {
		for r := lo; r <= hi; r++ {
			mark(r)
		}
	}
	markRange(0x80, 0x9f)
	mark(0xad)
	mark(0x180e)
	markRange(0x300, 0x36f)
	markRange(0x200b, 0x200f)
	markRange(0x202a, 0x202e)
	markRange(0x2060, 0x2069)
	mark(0xfe0f)
	mark(0xfeff)
	mark(0xe0001)
	markRange(0x1d400, 0x1d6a3)
	markRange(0x1d7ce, 0x1d7ff)
	for _, r := range "ΑαАаСсΕЕеΙιІіİıKΜМΝνΟОοоΡРрЅѕſΤТΧХх⁄∕。｡․" {
		mark(r)
	}
	for _, s := range unicode.White_Space.R16 {
		for r := rune(s.Lo); r <= rune(s.Hi); r += rune(s.Stride) {
			if r >= utf8.RuneSelf {
				mark(r)
			}
		}
	}
	for _, s := range unicode.White_Space.R32 {
		for r := rune(s.Lo); r <= rune(s.Hi); r += rune(s.Stride) {
			if r >= utf8.RuneSelf {
				mark(r)
			}
		}
	}
	markRange(0xff01, 0xff5e)
	markRange(0xfe50, 0xfe6b)
	markRange(0xfb00, 0xfb06)
	return m
}

// Conservative container eligibility gate matching ragel/wire_format.go.
func needWireContainer(n int, trim *ragel.TrackTrimStats, mask *[4]uint64, tr ragel.TrackKind, st *ragel.StreamStats, php, pickle bool, cg uint64, cgOK bool, wg uint64) bool {
	if trim.TrimLen+trim.LeadWS+trim.TrailWS != n || *mask == [4]uint64{} {
		return true
	}
	if n > 16384 {
		if !cgOK || tr != ragel.TrackRaw || st == nil || trim.LeadWS >= 8192 {
			return true
		}
		if int(st.Freq[' '])+int(st.Freq['\t'])+int(st.Freq['\r'])+int(st.Freq['\n']) >= 8192 {
			return true
		}
	}
	// The base64 decoder applies its size limit after trimming.
	if n > 8192 && n <= 16384 && trim.TrimLen <= 8192 {
		return true
	}
	const eyJMask1 = (uint64(1) << ('e' - 64)) | (uint64(1) << ('y' - 64)) | (uint64(1) << ('J' - 64))
	phpLead := trim.FirstByte == 'a' || trim.FirstByte == 'O' || trim.FirstByte == 'o' || trim.FirstByte == 'C' || trim.FirstByte == 'c'
	phpTopHit := phpLead && n >= 6 && maskHas(mask, ':') && mask[0]&(0x3ff<<'0') != 0 && (maskHas(mask, '"') || maskHas(mask, '{')) &&
		(trim.FirstByte == 'a' || !cgOK || cg&(1<<cgBitPHPObj) != 0)
	phpEmbHit := n >= 8 && maskHas(mask, ':') && mask[0]&(0x3ff<<'0') != 0 && maskHas(mask, '{') && maskHas(mask, '"') &&
		((cgOK && cg&(1<<cgBitPHPObj) != 0) || (!cgOK && (maskLetter(mask, 'o') || maskLetter(mask, 'c'))))
	yamlHit := maskHas(mask, '!') && (!cgOK || cg&(1<<cgBitWireYAML) != 0)
	jwsHit := n >= 11 && maskHas(mask, '.') && mask[1]&eyJMask1 == eyJMask1 && (!cgOK || cg&(1<<cgBitWireMagic) != 0)
	if yamlHit ||
		(n >= 6 && maskHas(mask, '\n') && (trim.FirstByte == 'c' || trim.FirstByte == '(')) ||
		phpTopHit || phpEmbHit || jwsHit {
		return true
	}
	return wireContainerPossible(n, trim, mask, php, pickle, cg, cgOK, wg)
}

// wireContainerPossible returns true only if EvalWireFormat can possibly detect
// any binary/text serialization container, Compact JWS, XML, YAML, PHP, Pickle,
// or Base64/Hex-wrapped container on the track.
func wireContainerPossible(n int, trim *ragel.TrackTrimStats, mask *[4]uint64, phpCand, pickleTextCand bool, cg uint64, cgOK bool, wg uint64) bool {
	if phpCand || pickleTextCand {
		return true
	}
	// XML container: first non-WS byte is '<' with '>' or '<?xml'/'<!doctype'.
	if trim.FirstByte == '<' && (maskHas(mask, '>') || maskHas(mask, '?') || maskHas(mask, '!')) {
		return true
	}
	// YAML container only triggers wireFormatToClassical when wfGateYAMLExpr0 matched.
	if wg&(1<<wfGateYAMLExpr0) != 0 && maskHas(mask, '!') && (!cgOK || cg&(1<<cgBitWireYAML) != 0) {
		return true
	}
	// Compact JWS (`eyJ<hdr>.<payload>.<sig>`).
	const eyJMask1 = (uint64(1) << ('e' - 64)) | (uint64(1) << ('y' - 64)) | (uint64(1) << ('J' - 64))
	if n >= 16 && mask[0]&(1<<'.') != 0 && mask[1]&eyJMask1 == eyJMask1 && (!cgOK || cg&(1<<cgBitWireMagic) != 0) {
		return true
	}
	// Raw binary / Gzip / Zlib / Java / .NET / Pickle / Ruby / Hessian header.
	const binCtrl0 = uint64(0xffffffff) &^ (1<<'\t' | 1<<'\n' | 1<<'\r')
	if mask[0]&binCtrl0 != 0 || mask[1]>>63 != 0 || (mask[2]|mask[3]) != 0 {
		return true
	}
	// Spaced hex Java header (`ac ed 00 05`).
	if n >= 8 && (trim.FirstByte|32 == 'a' || trim.FirstByte == '\\') &&
		maskLetter(mask, 'a') && maskLetter(mask, 'c') && maskLetter(mask, 'e') && maskLetter(mask, 'd') &&
		maskHas(mask, '0') && maskHas(mask, '5') {
		return true
	}
	// Embedded Base64 binary container prefixes (`rO0AB`, `H4sI`, `eJx`, `Tzo`, `YTo`, `gASV`, `BAh`, `/wEP`, `/wEY`).
	if n >= 12 && mask[1]&0x7fffffe != 0 {
		if cgOK {
			if cg&(1<<cgBitWireMagic|1<<cgBitViewState) != 0 {
				return true
			}
		} else {
			m0, m1 := mask[0], mask[1]
			const (
				rO0AB0 = uint64(1) << '0'
				rO0AB1 = (1 << ('r' - 64)) | (1 << ('O' - 64)) | (1 << ('A' - 64)) | (1 << ('B' - 64))
				h4sI0  = uint64(1) << '4'
				h4sI1  = (1 << ('H' - 64)) | (1 << ('s' - 64)) | (1 << ('I' - 64))
				eJx1   = (1 << ('e' - 64)) | (1 << ('J' - 64)) | (1 << ('x' - 64))
				tzo1   = (1 << ('T' - 64)) | (1 << ('z' - 64)) | (1 << ('o' - 64))
				yto1   = (1 << ('Y' - 64)) | (1 << ('T' - 64)) | (1 << ('o' - 64))
				gASV1  = (1 << ('g' - 64)) | (1 << ('A' - 64)) | (1 << ('S' - 64)) | (1 << ('V' - 64))
				bAh1   = (1 << ('B' - 64)) | (1 << ('A' - 64)) | (1 << ('h' - 64))
				wE0    = uint64(1) << '/'
				wE1    = (1 << ('w' - 64)) | (1 << ('E' - 64))
				py1    = (1 << ('P' - 64)) | (1 << ('Y' - 64))
			)
			if (m0&rO0AB0 == rO0AB0 && m1&rO0AB1 == rO0AB1) ||
				(m0&h4sI0 == h4sI0 && m1&h4sI1 == h4sI1) ||
				(m1&eJx1 == eJx1) ||
				(m1&tzo1 == tzo1) ||
				(m1&yto1 == yto1) ||
				(m1&gASV1 == gASV1) ||
				(m1&bAh1 == bAh1) ||
				(m0&wE0 == wE0 && m1&wE1 == wE1 && m1&py1 != 0) {
				return true
			}
		}
	}
	// Pure Base64-wrapped binary container.
	const wfB64SpaceM0 = uint64(0x3ff<<'0') | (1 << '+') | (1 << '-') | (1 << '/') | (1 << '=') | (1 << ' ') | (1 << '\t') | (1 << '\r') | (1 << '\n')
	const wfB64SpaceM1 = uint64(0x3ffffff<<('A'-64)) | uint64(0x3ffffff<<('a'-64)) | (1 << ('_' - 64))
	if n >= 8 && n <= 8192 && (mask[0]&^wfB64SpaceM0)|(mask[1]&^wfB64SpaceM1) == 0 {
		return true
	}
	return false
}

func pubHTTPStateFromRef(rv ragel.ReferenceViewFacts) uint8 {
	if rv.Facts.Status != 0 || rv.Facts.Dirty || rv.Facts.Relative || rv.Facts.Scheme&referenceWeb == 0 ||
		rv.Facts.Count != 2 || rv.Facts.At >= 0 || rv.Facts.Gapped || rv.Facts.Upper || rv.Facts.Changed {
		return 1 // not public HTTP
	}
	if rv.HostIP.Valid && rv.HostIP.Scope != ragel.IPScopePublic {
		return 1 // not public HTTP
	}
	state := uint8(2) // public HTTP base
	if rv.Facts.PathSpace {
		state |= 4
	}
	if rv.Facts.Encoded {
		state |= 8
	}
	return state
}

func pubHTTPStateAllows(state uint8, allowQuerySpaces, allowQueryEscapes bool) bool {
	if state&2 == 0 {
		return false
	}
	if !allowQuerySpaces && state&4 != 0 {
		return false
	}
	if !allowQueryEscapes && state&8 != 0 {
		return false
	}
	return true
}

func (w *HTTPRegionWorkspace) isPublicHTTPOutput(index int, out ragel.RegionOutput, tr ragel.TrackKind, st *ragel.StreamStats, acts ragel.ActionFacts, allowQuerySpaces, allowQueryEscapes bool) bool {
	if st == nil || st.NullBytes != 0 {
		return false
	}
	anc := outAnchorBits(acts, tr)
	if anc&(ancHTTPPlain|ancHTTPSPlain) == 0 {
		return false
	}
	if w.postCache.index == index && tr <= ragel.TrackDecoded {
		if state := w.postCache.pubHTTP[tr]; state != 0 {
			return pubHTTPStateAllows(state, allowQuerySpaces, allowQueryEscapes)
		}
	}
	vs := ragel.ViewSpec{Kind: ragel.ViewRaw}
	if tr == ragel.TrackDecoded {
		if st.SingleLayerURL && !maskHas(&st.RawByteMask, '+') && (st.URLDecodedUpper || st.RawByteMask[1]&0x07fffffe != 0) {
			vs = ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctLitUTF8}
		} else {
			vs.Kind = ragel.ViewDecoded
		}
	}
	// The public-state projection consumes only the grammar and host IP.
	// The delivery retains the grammar for a later destination projection.
	rv, ok := out.RescanViews().EvalReferenceView(vs, destinationSyntax, ragel.ReferenceViewOptions{})
	var state uint8 = 1
	if ok {
		state = pubHTTPStateFromRef(rv)
	}
	if w.postCache.index == index && tr <= ragel.TrackDecoded {
		w.postCache.pubHTTP[tr] = state
	}
	return pubHTTPStateAllows(state, allowQuerySpaces, allowQueryEscapes)
}

func (w *HTTPRegionWorkspace) cachedEvalClassicalOutput(index int, out ragel.RegionOutput, acts ragel.ActionFacts, tr ragel.TrackKind, flags *payloadFlagIDs, key bindingRole, allowSSRF bool) (m classicalInspectMatch, ok bool, reinforced bool, available bool) {
	if w != nil && !key.affectsValue() && allowSSRF && w.postCache.index == index && tr <= ragel.TrackDecoded {
		if w.postCache.classicalDone[tr] {
			return w.postCache.classical[tr], w.postCache.classicalOK[tr], w.postCache.classicalReinf[tr], w.postCache.classicalAvail[tr]
		}
		m, ok, reinforced, available = evalClassicalOutput(out, acts, tr, flags, 0, true)
		w.postCache.classicalDone[tr] = true
		w.postCache.classical[tr] = m
		w.postCache.classicalOK[tr] = ok
		w.postCache.classicalReinf[tr] = reinforced
		w.postCache.classicalAvail[tr] = available
		return m, ok, reinforced, available
	}
	return evalClassicalOutput(out, acts, tr, flags, key, allowSSRF)
}

func corroborateMorphologyOutput(out ragel.RegionOutput, acts ragel.ActionFacts, nf ragel.NarrowingFacts, flags *payloadFlagIDs, regs *payloadRegIDs, subs *payloadSubIDs, wordOnly, rawDoc, decDoc, narrow, rawCls, decCls bool) (settled bool, avail bool) {
	return (*HTTPRegionWorkspace)(nil).corroborateMorphologyOutput(-1, out, acts, nf, flags, regs, subs, wordOnly, rawDoc, decDoc, narrow, rawCls, decCls)
}

func (w *HTTPRegionWorkspace) cachedColdScalarProof(index int, out ragel.RegionOutput, tr ragel.TrackKind, isForm, isJSON, isPath bool, mask *[4]uint64, hasNUL bool) (HTTPBehavior, ragel.TrackKind) {
	if !hasNUL && w.postCache.index == index && tr <= ragel.TrackDecoded {
		if c := w.postCache.coldScalar[tr]; c != 0 {
			if c == 0xff {
				return 0, 0
			}
			return HTTPBehavior(c), w.postCache.coldScalarTr[tr]
		}
		beh, outTr := evalColdScalarProof(out, tr, isForm, isJSON, isPath, mask, false)
		if beh == 0 {
			w.postCache.coldScalar[tr] = 0xff
		} else {
			w.postCache.coldScalar[tr] = uint8(beh)
			w.postCache.coldScalarTr[tr] = outTr
		}
		return beh, outTr
	}
	return evalColdScalarProof(out, tr, isForm, isJSON, isPath, mask, hasNUL)
}

func (w *HTTPRegionWorkspace) corroborateMorphologyOutput(index int, out ragel.RegionOutput, acts ragel.ActionFacts, nf ragel.NarrowingFacts, flags *payloadFlagIDs, regs *payloadRegIDs, subs *payloadSubIDs, wordOnly, rawDoc, decDoc, narrow, rawCls, decCls bool) (settled bool, avail bool) {
	if wordOnly {
		if !rawCls {
			return true, true
		}
		cm, ok, _, av := w.cachedEvalClassicalOutput(index, out, acts, ragel.TrackRaw, flags, 0, true)
		if !av {
			return false, false
		}
		return !ok && cm == (classicalInspectMatch{}), true
	}
	if rawDoc && (lazySubReg(out, acts, ragel.TrackRaw, subs.regexDef, regs.regexRuleScore) != 0 || lazySubReg(out, acts, ragel.TrackRaw, subs.configLog, regs.cfgLogScore) != 0) {
		return false, true
	}
	if decDoc && (lazySubReg(out, acts, ragel.TrackDecoded, subs.regexDef, regs.regexRuleScore) != 0 || lazySubReg(out, acts, ragel.TrackDecoded, subs.configLog, regs.cfgLogScore) != 0) {
		return false, true
	}
	if narrow {
		if gm, ok := evaluateGhostNarrowing(nf, false, true); ok || gm != (ghostBitsMatch{}) {
			return false, true
		}
	}
	if rawCls {
		cm, ok, _, av := w.cachedEvalClassicalOutput(index, out, acts, ragel.TrackRaw, flags, 0, true)
		if !av {
			return false, false
		}
		if ok || cm != (classicalInspectMatch{}) {
			return false, true
		}
	}
	if decCls {
		cm, ok, _, av := w.cachedEvalClassicalOutput(index, out, acts, ragel.TrackDecoded, flags, 0, true)
		if !av {
			return false, false
		}
		if ok || cm != (classicalInspectMatch{}) {
			return false, true
		}
	}
	return true, true
}

// evalColdScalarProof runs bounded peeling & compiled dictionary matching
// strictly on cold fields that survived sparse admission & benign skip gates.
func evalColdScalarProof(out ragel.RegionOutput, tr ragel.TrackKind, isForm, isJSON, isPath bool, mask *[4]uint64, hasNUL bool) (HTTPBehavior, ragel.TrackKind) {
	baseHits, baseOK := outScalarProofBits(out, tr)
	viewLen := out.Meta().Length(tr)
	st := out.BorrowStats()
	pureB64 := isPureBase64Mask(mask)
	if pureB64 {
		hasStd := maskHas(mask, '+') || maskHas(mask, '/')
		hasURL := maskHas(mask, '-') || maskHas(mask, '_')
		if ((!isPath && hasStd || maskHas(mask, '+')) && hasURL) || mask[1] == 0 || (!isPath && viewLen&3 == 1 && !maskHas(mask, '=')) {
			pureB64 = false
		} else if !isPath && st != nil {
			trim := &st.RawTrim
			if tr == ragel.TrackDecoded {
				trim = &st.NormTrim
			}
			c0 := trim.FirstByte
			if c0 == 'A' || c0 == 'B' || (c0 >= 'E' && c0 <= 'H') {
				pureB64 = false
			}
		}
	}
	allowB64 := isPath || pureB64 || (maskHas(mask, '{') && maskHas(mask, '"')) || (maskHas(mask, '%') && maskLetter(mask, 'd'))
	b64JSON := maskHas(mask, '{') && maskHas(mask, '"') && viewLen >= 16 && (tr != ragel.TrackRaw || st == nil || st.QuotesDouble >= 2)
	b64Quoted := allowB64 && maskHas(mask, '"') && viewLen >= 12 && viewLen <= 6144
	needB64 := allowB64 && viewLen >= 8 && viewLen <= 6144 && (pureB64 || b64JSON || b64Quoted)
	needPaddedTail := false
	if viewLen >= 256 && baseOK && viewLen <= 24576 {
		const identM0 = (uint64(0x3ff) << '0') | (1 << '-')
		const identM1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
		// AllowPaddedTail requires >=64 leading [A-Za-z0-9_-] bytes followed by a non-ident byte.
		if (mask[0]&^identM0 | mask[1]&^identM1 | mask[2] | mask[3]) != 0 {
			if env, ok := out.Facts().Envelope(tr); ok {
				needPaddedTail = env.LeadIdent64
			} else {
				needPaddedTail = true
			}
		}
	}
	needPct := maskHas(mask, '%')
	if needPct && st != nil {
		if tr == ragel.TrackDecoded {
			needPct = st.NormDecodeFlags&ragel.DecodeFlagPercentHex != 0
		} else {
			needPct = st.RawDecodeFlags&ragel.DecodeFlagPercentHex != 0
		}
	}
	var singleLayerDecHits uint64
	if needPct && tr == ragel.TrackRaw && baseOK && viewLen <= 24576 && !hasNUL &&
		st != nil && st.SingleLayerURL && st.HasDecoded && st.NormLen > 0 && st.NormLen <= 24576 &&
		st.NullBytes == 0 && st.Backslashes == 0 && st.HighBytes == 0 && st.NormHighBytes == 0 &&
		(!isForm || st.QueryPlusDecoded || !maskHas(&st.RawByteMask, '+')) &&
		!(isPath && maskHas(&st.NormByteMask, ';') && !maskHas(&st.RawByteMask, ';')) {
		if decHits, decOK := outScalarProofBits(out, ragel.TrackDecoded); decOK {
			decNeedsFold := st.NormByteMask[0]&(1<<'\r'|1<<'\b') != 0
			decNeedsB64 := allowB64 && st.NormLen >= 8 && st.NormLen <= 6144 &&
				(isPureBase64Mask(&st.NormByteMask) || (maskHas(&st.NormByteMask, '"') && (maskHas(&st.NormByteMask, '{') || isPath)))
			if !decNeedsFold && !decNeedsB64 {
				needPct = false
				singleLayerDecHits = decHits
			}
		}
	}
	// The scalar decoder bounds folding to 2 KiB and escape processing
	// to 8 KiB. Any UTF-8 lead byte outside scalarFoldAllowedLeadMask3
	// (e.g., CJK Han 0xe4..0xe9 or Latin-1 0xc3) or lone continuation
	// bytes without a lead byte always fail scalarFoldPlan.Apply.
	topFoldHigh := (mask[2]|mask[3] != 0) && mask[3] != 0 && (mask[3]&^scalarFoldAllowedLeadMask3 == 0)
	needFold := (viewLen <= 2048 || st == nil) && (topFoldHigh || mask[0]&(1<<'\r'|1<<'\b') != 0)
	// requestHexPlan only decodes \xHH, \XHH, \uHHHH, \UHHHH (ByteOnly + KeepUnknown).
	hasHexDigit := mask[0]&(0x3ff<<'0') != 0 || mask[1]&((uint64(0x3f)<<('A'-64))|(uint64(0x3f)<<('a'-64))) != 0
	needHexEsc := maskHas(mask, '\\') && (maskLetter(mask, 'x') || maskLetter(mask, 'u')) && hasHexDigit
	needEscape := (viewLen <= 8192 || st == nil) && (needPct || needHexEsc || hasNUL)
	needPeel := !baseOK || viewLen > 24576 || needPaddedTail || needFold || needEscape || needB64
	var sf ragel.ScalarViewFacts
	if needPeel {
		vk := ragel.ViewRaw
		if tr == ragel.TrackDecoded {
			vk = ragel.ViewDecoded
		}
		pct := viewPctLitKeepNul
		if isForm {
			pct = viewPctFormKeepNul
		}
		var ok bool
		sf, ok = out.RescanViews().EvalScalarView(ragel.ViewSpec{Kind: vk}, ragel.ScalarViewSpec{
			MaxBytes: 24576, AllowPercentPeel: 4, AllowPlusSpace: isForm,
			AllowHexEscape: isJSON || maskHas(mask, '\\'), AllowBase64Peel: allowB64,
			AllowPaddedTail: true, StripNUL: hasNUL, Percent: pct, Escape: requestHexPlan,
			Fold: scalarFoldPlan, Literals: httpScalarProofMask, PeeledLiterals: httpScalarPeeledMask,
			BoolWords: httpSQLBoolWords, StripLeadingSlash: isPath, SkipBaseLiterals: baseOK && viewLen <= 24576,
		})
		if !ok {
			return 0, 0
		}
	}
	hitsLo := sf.LiteralHitsLo | singleLayerDecHits
	if baseOK && viewLen <= 24576 {
		hitsLo |= baseHits
	}
	if out.Width() > 576 {
		hitsLo &^= 1 << scBitPath
	}
	if isPath && maskHas(mask, ';') && hitsLo&(1<<scBitXSS) != 0 {
		if (sf.PeeledLayers > 0 || singleLayerDecHits != 0 || tr == ragel.TrackDecoded) && hitsLo&(1<<scBitCMD|1<<scBitSQL) == 0 {
			if st != nil && !maskHas(&st.RawByteMask, '<') && st.NestedLayers <= 2 {
				hitsLo &^= 1 << scBitXSS
			}
		}
	}
	if isForm && sf.PeeledLayers >= 2 && hitsLo&(1<<scBitSQL) != 0 {
		hitsLo &^= 1 << scBitSQL
	}
	if tr == ragel.TrackDecoded && hitsLo&(1<<scBitXSS) != 0 {
		if st != nil && st.HTMLEntCount > 0 && !maskHas(&st.RawByteMask, '<') && st.URLEncBytes == 0 && st.Backslashes == 0 {
			hitsLo &^= 1 << scBitXSS
		}
	}
	if beh := scalarMaskToBehavior(hitsLo); beh != 0 {
		if sf.PeeledLayers > 0 || sf.Base64Decoded || sf.PaddedTail || (singleLayerDecHits != 0 && baseHits == 0) {
			return beh, ragel.TrackDecoded
		}
		return beh, tr
	}
	if sf.HasPeeledNumRelation {
		return HTTPBehaviorSQL, ragel.TrackDecoded
	}
	if sf.HasPeeledBracedArith {
		return HTTPBehaviorTemplateProbe, ragel.TrackDecoded
	}
	return 0, 0
}

// admitCleanPublicHTTPDestOutput proves in one EvalReferenceView pass that a
// LocQuery/LocBody public http(s):// URL carries zero destination SSRF/redirect
// or path evidence, matching captureDestination + isPostDestVerifiedCleanPublicHTTPURLOutput
// while allowing admitSparseLayoutOutput to settle the field before ranking/observeOutput.
func (w *HTTPRegionWorkspace) admitCleanPublicHTTPDestOutput(index int, f httpParamRef, meta *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, hasNorm bool, cueTrack ragel.TrackKind, vm *[4]uint64, ancRaw, ancView uint64) bool {
	if (f.loc != LocQuery && f.loc != LocBody) || meta.component != httpValueOnly ||
		meta.identifier || meta.filename || meta.fileContent || meta.literal ||
		meta.invalidEscapes != 0 || meta.truncated || meta.broken || meta.conflict || meta.overflow ||
		meta.hasNameUse(f.name, useDirective|useRoute|useTarget|useFetch) || eqFoldASCII(unsafeStrBytes(f.name), "file") {
		return false
	}
	if ancView&(ancHTTPPlain|ancHTTPSPlain) == 0 || ancView&ancProtoVer != 0 || ancRaw&ancProtoVer != 0 {
		return false
	}
	n := out.Width()
	if n < 11 || n > 4096 || st.BytesTotal != n ||
		st.NullBytes != 0 || st.HighBytes != 0 || st.NormHighBytes != 0 ||
		st.Backslashes != 0 || st.HexUniEsc != 0 || st.HTMLEntCount != 0 ||
		st.CommentHits != 0 || st.EvasionUnicodeHits != 0 || st.HasFences {
		return false
	}
	if st.RawByteMask[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') != 0 ||
		st.RawByteMask[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<('}'&63)|1<<(0x60&63)) != 0 ||
		(st.RawByteMask[2]|st.RawByteMask[3]) != 0 {
		return false
	}
	if hasNorm {
		if !st.SingleLayerURL || st.NormLen <= 0 || maskHas(&st.NormByteMask, '%') || maskHas(&st.RawByteMask, '+') ||
			(st.NormByteMask[2]|st.NormByteMask[3]) != 0 ||
			outTailEdgeBits(out, ragel.TrackDecoded)&tailEdgeExec != 0 {
			return false
		}
	} else if st.URLEncBytes != 0 {
		return false
	}
	if outTailEdgeBits(out, ragel.TrackRaw)&tailEdgeExec != 0 {
		return false
	}
	reqPath := w.frame.batch.wireIntegrity.reqPath
	hasOrigin := w.originHostHash != 0
	use := incidentalDestination
	if hasOrigin && fetchRequestPath(reqPath) && !meta.hasNameUse(f.name, useMetadata) {
		use = fetchDestination
	}
	urlCarrier := f.loc == LocQuery || meta.container == httpForm && !meta.textPair
	protoRel := (ancRaw&ancSlashSlash != 0 && ancRaw&ancSlashSlashSlash == 0) ||
		((urlCarrier || meta.container == httpJSON) && ancRaw&ancPct2F2F != 0 && ancRaw&ancPct2F2F2F == 0)
	if hasOrigin && meta.depth <= 1 && !meta.historyURL && !meta.hasNameUse(f.name, usePassive) && protoRel {
		return false
	}
	opts := httpReferenceViewOpts
	opts.OriginHostHash = w.originHostHash
	opts.OriginDomainHash = w.originDomainHash
	opts.IsURLCarrier = urlCarrier
	vs := ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 3 * maxProofBytes}
	if hasNorm {
		if st.URLDecodedUpper || st.RawByteMask[1]&0x07fffffe != 0 {
			vs = ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctLitUTF8, MaxBytes: 3 * maxProofBytes}
		} else {
			vs.Kind = ragel.ViewDecoded
		}
	}
	rv, ok := out.RescanViews().EvalReferenceView(vs, destinationSyntax, opts)
	if !ok {
		return false
	}
	state := pubHTTPStateFromRef(rv)
	if w.postCache.index == index && cueTrack <= ragel.TrackDecoded {
		w.postCache.pubHTTP[cueTrack] = state
	}
	if !pubHTTPStateAllows(state, true, false) {
		return false
	}
	if evalReferenceDestination(rv, use, hasOrigin, w.originHostHash, w.originDomainHash) != 0 {
		return false
	}
	if hasNorm && ancRaw&(ancSlashSlash|ancHTTPPlain|ancHTTPSPlain|ancPct2F2F) != 0 {
		if rvRaw, okRaw := out.RescanViews().EvalReferenceView(ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 3 * maxProofBytes}, destinationSyntax, opts); okRaw {
			if w.postCache.index == index && ancRaw&(ancHTTPPlain|ancHTTPSPlain) != 0 {
				w.postCache.pubHTTP[ragel.TrackRaw] = pubHTTPStateFromRef(rvRaw)
			}
			if evalReferenceDestination(rvRaw, use, hasOrigin, w.originHostHash, w.originDomainHash) != 0 {
				return false
			}
		}
	}
	pasKey := passiveResourceKey(f.name)
	return !outHasResourcePath(out, cueTrack, vm, pasKey) && (!hasNorm || !outHasResourcePath(out, ragel.TrackRaw, &st.RawByteMask, pasKey))
}

// The active-track proof already tried the JSON spelling before the
// decoded one. Only the raw spelling remains on this fallback.
func evalRawStructuredFallback(out ragel.RegionOutput, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, form, json bool) (HTTPBehavior, ragel.TrackKind) {
	return evalStructuredColdProofView(out, ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: maxProofBytes}, ragel.TrackRaw, &st.RawByteMask, f, m, st, form, json, false)
}

// Outside filename fields we consume neither exact basename nor prefix
// classes. The two optional strip tokens both require '2', '0' and 'b'.
// A JSON unescape may introduce any of those bytes, so keep the full plan.
var ordinaryPathSpec, plainPathSpec = func() (*ragel.PathNameSpec, *ragel.PathNameSpec) {
	p := *httpPathNameSpec
	p.ExactNameClassifier, p.PrefixMask = nil, nil
	plain := p
	plain.StripTokens = nil
	return &p, &plain
}()

func coldPathSpec(mask *[4]uint64, filename, unescaped bool) *ragel.PathNameSpec {
	if filename || unescaped {
		return httpPathNameSpec
	}
	if (maskHas(mask, '%') || maskHas(mask, '\\')) && maskHas(mask, '2') && maskHas(mask, '0') && maskLetter(mask, 'b') {
		return ordinaryPathSpec
	}
	return plainPathSpec
}

func possiblePathSubExpr(mask *[4]uint64, trim *ragel.TrackTrimStats) bool {
	const delimiters = 1<<'$' | 1<<'(' | 1<<')'
	if mask[0]&delimiters != delimiters && !maskHas(mask, 0x60) {
		return false
	}
	b := trim.FirstByte
	return trim.LeadWS == 0 && (isASCIIAlphaByte(b) || b-'0' <= 9 || b == '_' || b == '-' || b == '.' || b == '$' || b == 0x60)
}

func possibleBoolWord(mask *[4]uint64) bool {
	return mask[2]|mask[3] != 0 || maskHas(mask, '\\') ||
		maskLetter(mask, 'o') && maskLetter(mask, 'r') ||
		maskLetter(mask, 'a') && maskLetter(mask, 'n') && maskLetter(mask, 'd')
}

func possibleStructuredJSON(out ragel.RegionOutput, tr ragel.TrackKind, mask *[4]uint64, st *ragel.StreamStats, trim *ragel.TrackTrimStats, unescaped bool) bool {
	if unescaped {
		// The first non-space byte survives unless it starts an escape.
		raw := &st.RawTrim
		return raw.TrimLen == 0 || raw.FirstByte == '\\' || raw.FirstByte == '{' || raw.FirstByte == '[' || raw.FirstByte == 0xef
	}
	n := out.Meta().Length(tr)
	if n < 2 || n > maxProofBytes {
		return false
	}
	switch trim.FirstByte {
	case 0xef:
		// Fullwidth `｛` (0xef 0xbd 0x9b) folding requires len in [6, 2048].
		return n >= 6 && n <= 2048 && maskHas(mask, 0xbd) && maskHas(mask, 0x9b)
	case '[':
		if n <= 4 {
			return false
		}
		if maskHas(mask, '{') {
			return true
		}
		// Without '{', only depth>=24 or ["key",-int]/[["key",n1],["key",n2]] tuples can hit.
		if (tr == ragel.TrackRaw && (st.RawMaxBracketNest >= 23 || st.Freq['['] >= 23)) ||
			(tr == ragel.TrackDecoded && st.NormSymbols >= 24) {
			return true
		}
		if !maskHas(mask, '"') {
			return false
		}
		if maskHas(mask, '\\') {
			return true
		}
		if mask[0]&(0x3ff<<'0') == 0 {
			return false
		}
		if maskHas(mask, '-') {
			return true
		}
		return tr != ragel.TrackRaw || st.Freq['['] == 0 || st.Freq['['] >= 3
	case '{':
		if maskHas(mask, '"') {
			return maskHas(mask, ':') || n >= 24
		}
		// Without '"', no object keys, string values, or tuple keys exist; only depth>=24 can fire.
		if n < 24 {
			return false
		}
		if tr == ragel.TrackRaw {
			if st.Freq['{'] > 0 {
				return int(st.Freq['{'])+int(st.Freq['[']) >= 23
			}
			return st.RawMaxBracketNest >= 12
		}
		return st.NormSymbols >= 23
	}
	return false
}

func possibleArchive(width int, mask *[4]uint64, unescaped bool) bool {
	if width < 12 {
		return false
	}
	hasZipCtrl := mask[0]&0x7e != 0 ||
		(unescaped && maskHas(mask, '\\') && maskLetter(mask, 'u') && maskHas(mask, '0') &&
			((maskHas(mask, '3') && maskHas(mask, '4')) || (maskHas(mask, '1') && maskHas(mask, '2'))))
	if hasZipCtrl && maskLetter(mask, 'p') && maskLetter(mask, 'k') {
		// A directory mismatch requires at least one local or central entry.
		if unescaped || width >= 30 && (mask[0]&0x18 == 0x18 || mask[0]&0x06 == 0x06) {
			return true
		}
	}
	if width >= 263 && maskLetter(mask, 'u') && maskLetter(mask, 's') && maskLetter(mask, 't') && maskLetter(mask, 'r') &&
		(unescaped || maskLetter(mask, 'a') && mask[0]&(1<<'1'|1<<'2') != 0) {
		return true
	}
	if !maskHas(mask, '=') || !maskLetter(mask, 'l') || !maskLetter(mask, 'k') || !maskLetter(mask, 'n') ||
		!(maskLetter(mask, 't') || maskLetter(mask, 'y') || maskLetter(mask, 'h')) {
		return false
	}
	m := &httpArchiveContainerSpec.MarkerMasks
	return unescaped || m[0].Possible(mask) && (m[1].Possible(mask) || m[2].Possible(mask))
}

// The negative proof requires both passive dictionaries on this track.
// A missing projection falls through to the complete view matcher.
func possibleWireFactory(out ragel.RegionOutput, tr ragel.TrackKind, n int) bool {
	if n < 10 || n > 16384 {
		return false
	}
	if cg, ok := outColdGateBits(out, tr); !ok || cg&(1<<cgBitFactoryTail) != 0 {
		return true
	}
	lex, ok := out.Literals(tr).Mask(fieldLexMask)
	return !ok || lex[0]&(1<<lexObjTmplDanger) != 0
}

// Only bit 1 is consumed outside the container plan. Every such term
// starts with an observed expression opener or a backslash escape.
func possibleWireExpression(out ragel.RegionOutput, tr ragel.TrackKind, n int, m *[4]uint64) bool {
	if n < 5 || n > 16384 {
		return false
	}
	if maskHas(m, '\\') && maskHas(m, '2') && maskHas(m, '4') && (maskLetter(m, 'x') || maskLetter(m, 'u')) {
		return true
	}
	if !maskHas(m, ':') && !maskHas(m, '.') {
		return false
	}
	lex, ok := out.Literals(tr).Mask(fieldLexMask)
	return !ok || lex[0]&(1<<lexScalarTmplDanger) != 0
}

// The caller already excluded ".." and "--". A slash pair, a dotted
// key fragment or a scheme outside the anchor table still needs the
// complete text plan. Missing observations never establish absence.
func displayWordsExcluded(out ragel.RegionOutput, tr ragel.TrackKind, m *[4]uint64) bool {
	st := out.BorrowStats()
	if st == nil || st.FastScalarCertified || out.Meta().Length(tr) == 0 ||
		maskHas(m, '/') && (tr != ragel.TrackRaw || st.Freq['/'] != 1) ||
		maskHas(m, '.') && maskLetter(m, 'e') && maskLetter(m, 'y') && maskLetter(m, 'j') {
		return false
	}
	if maskHas(m, ':') {
		first := st.RawTrim.FirstByte
		if tr == ragel.TrackDecoded {
			first = st.NormTrim.FirstByte
		}
		switch first | 32 {
		case 'g', 'd', 'l', 'j', 'v':
			return false
		}
	}
	acts := out.Actions()
	anc, ok := acts.Classes(tr, fieldAnchorClassifier)
	return ok && anc&(ancMagicB64|ancDataPharHTTP|ancFileScheme|ancTwoCharCmd) == 0
}

// Both record profiles require exact outer delimiters. Nonempty objects
// also require at least one quoted key and a colon. Arrays may be scalar.
func possibleRecordForm(st *ragel.StreamStats, decoded bool) bool {
	n, trim, mask := st.BytesTotal, &st.RawTrim, &st.RawByteMask
	if decoded {
		if !st.HasDecoded || st.NormLen == 0 {
			return true
		}
		n, trim, mask = st.NormLen, &st.NormTrim, &st.NormByteMask
	}
	if n < 2 || n > 4096 || trim.LeadWS != 0 || trim.TrailWS != 0 ||
		mask[2]|mask[3] != 0 || mask[0]&(0xffffffff|1<<'%'|1<<'\''|1<<'<'|1<<'>'|1<<'$') != 0 ||
		maskHas(mask, '\\') {
		return false
	}
	switch trim.FirstByte {
	case '[':
		return trim.LastByte == ']'
	case '{':
		return trim.LastByte == '}' && (n == 2 || n >= 7 && maskHas(mask, '"') && maskHas(mask, ':'))
	}
	return false
}

// A plain basename contributes only through an executable suffix or a
// compound extension. Keep all alternate spellings and embedded substrings
// that can report a result independently of those final bytes.
func possibleColdPath(out ragel.RegionOutput, tr ragel.TrackKind, st *ragel.StreamStats, mask *[4]uint64, trim *ragel.TrackTrimStats) bool {
	if possiblePathSubExpr(mask, trim) || mask[2]|mask[3] != 0 ||
		mask[0]&(0xffffffff&^(1<<'\t')|1<<'\'') != 0 || maskHas(mask, '\\') {
		return true
	}
	// EvalPathName exits early on `"` after Steps 3/4/6 unless outer-quoted (`"a.ext"`),
	// attribute-split (`";filename=`), tab-padded dot, or percent-encoded tokens exist.
	// Compact JSON objects (`{"ver":"1.2"}`) hit the early exit and return zero facts.
	if maskHas(mask, '"') {
		if (trim.LeadWS == 0 && trim.TrailWS == 0 && trim.FirstByte == '"' && trim.LastByte == '"') ||
			(maskHas(mask, ';') && maskHas(mask, '=')) ||
			maskHas(mask, '\t') || maskHas(mask, '%') {
			return true
		}
		return false
	}
	if maskHas(mask, '\t') || trim.TrailWS != 0 || trim.LastByte == '.' {
		return true
	}
	multi := tr != ragel.TrackRaw || st.Freq['.'] >= 2
	if maskHas(mask, '%') {
		// Encoded controls, alternate dots and strip tokens all have
		// an 8. An encoded attribute separator includes "%22%3b".
		if (tr != ragel.TrackRaw || st.Freq['%'] >= 3) &&
			(maskHas(mask, '8') && (maskLetter(mask, 'e') || maskLetter(mask, 'f')) ||
				maskHas(mask, '2') && maskHas(mask, '3') && maskLetter(mask, 'b') && maskLetter(mask, 'm')) {
			return true
		}
		// Preserve %20/%09 at EOF. Other encoded splits need a dot
		// on either side of a NUL, padding, quote, semicolon or pipe.
		if trim.LastByte == '0' || trim.LastByte == '9' ||
			multi && (maskHas(mask, '0') || maskHas(mask, '7') || maskHas(mask, '3') && maskLetter(mask, 'b')) {
			return true
		}
	}
	if maskHas(mask, ':') && (multi || maskHas(mask, '$')) ||
		multi && (maskHas(mask, ';') || maskHas(mask, '|')) {
		return true
	}
	if maskHas(mask, '=') {
		return false
	}
	tail, ok := out.Literals(tr).Endings(vecplan.FieldEndings())
	return !ok || tail&tailEdgeExec != 0 || multi && tail&tailEdgeUploadTail != 0
}

func outHasDottedUploadCand(out ragel.RegionOutput, tr ragel.TrackKind, m *[4]uint64) bool {
	if !maskHas(m, '.') {
		return false
	}
	tb := outTailEdgeBits(out, tr)
	if tb&tailEdgeExec != 0 {
		return true
	}
	if maskHas(m, ' ') {
		return false
	}
	st := out.BorrowStats()
	if st == nil {
		return true
	}
	trim := &st.RawTrim
	if tr == ragel.TrackDecoded {
		trim = &st.NormTrim
	}
	if trim.LastByte == '.' {
		return true
	}
	multiDot := tr != ragel.TrackRaw || st.Freq['.'] >= 2
	return multiDot && tb&tailEdgeUploadTail != 0
}

var httpDirFilterSpecNoScalar = func() *ragel.FilterExprSpec {
	c := *httpDirFilterSpec
	c.ScalarMask = nil
	return &c
}()

// O(1) first-byte & delimiter necessary condition for httpResPathPrefixClass.
func possibleResourcePathPrefix(out ragel.RegionOutput, tr ragel.TrackKind, m *[4]uint64) bool {
	st := out.BorrowStats()
	if st == nil {
		return true
	}
	trim := &st.RawTrim
	if tr == ragel.TrackDecoded {
		trim = &st.NormTrim
	}
	if trim.LeadWS != 0 {
		return false
	}
	switch trim.FirstByte | 32 {
	case '/':
		return maskLetter(m, 't') || maskLetter(m, 'v') || maskLetter(m, 'r') || maskLetter(m, 'p')
	case '\\':
		return maskLetter(m, 'e')
	case 'c':
		return maskHas(m, ':') && (maskHas(m, '\\') || maskHas(m, '/'))
	case 'p', 'e', 'z', 'b', 'o', 'r', 'f', 'j':
		return maskHas(m, ':')
	default:
		return false
	}
}
