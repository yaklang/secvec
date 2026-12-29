//go:build minirehs_regions

package secvec

import (

	"github.com/yaklang/minirehs/ragel"
)

// verifiedInertXMLDocument verifies that an HTTP field value is a well-formed,
// tag-balanced inert XML business document (such as CloudEvents XML envelopes)
// with zero DTD/DOCTYPE/ENTITY declarations, zero XInclude/XSD external schema
// imports or schemaLocation attributes, zero XSLT instructions, zero active
// HTML/XSS tags or event handlers, and zero slash-adjacent path traversal.
func verifiedInertXMLDocument(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, f httpParamRef, m *httpFieldMeta, e *payloadRulesEngine, v *PVec2x) bool {
	rawWidth := out.Width()
	customHeader := f.loc == LocHeader && !reservedHTTPKey([]byte(f.name))
	percentCarrier := f.loc == LocQuery || (f.loc == LocBody && m.container == httpForm) ||
		((f.loc == LocCookie || customHeader) && (st.URLEncBytes > 0 || st.RawDecodeFlags&ragel.DecodeFlagPercentU != 0))
	if (f.loc != LocBody && f.loc != LocQuery && f.loc != LocCookie && !customHeader) || m.component != httpValueOnly ||
		m.truncated || m.broken || m.conflict || m.overflow || m.identifier || m.filename || m.noTrack ||
		(percentCarrier && m.invalidEscapes != 0) || (!percentCarrier && st.RawDecodeFlags&ragel.DecodeFlagPercentHex != 0) ||
		isNavigationTarget(f.name) {
		return false
	}
	hexEscBad := st.HexUniEsc != 0 && (m.container != httpJSON || st.RawDecodeFlags&ragel.DecodeFlagUnsafeUnicodeEsc != 0)
	if !isFullFieldScanMeta(rawWidth, f, m, st) || st.BytesTotal < 16 || st.BytesTotal > 16384 ||
		!st.ValidUTF8 || st.NullBytes != 0 || st.B64Len != 0 ||
		st.EvasionUnicodeHits != 0 || st.BidiMarkHits != 0 || hexEscBad {
		return false
	}
	const allowedDecodeCtrls = uint64((1 << '\t') | (1 << '\n') | (1 << '\r'))
	if st.HasDecoded {
		if st.NormLen <= 0 || !st.NormValidUTF8 || st.NestedLayers > 1 ||
			(st.NormByteMask[0]&0xffffffff)&^allowedDecodeCtrls != 0 || st.NormByteMask[1]>>63 != 0 ||
			(percentCarrier && hasSelectivePctAlnumStats(st)) || st.NormDecodeFlags&ragel.DecodeFlagPercentHex != 0 {
			return false
		}
	}

	const allowedXMLFamilyMask = 1<<(DimPrimXXEEntity-24) |
		1<<(DimPrimXSSTagDOM-24) | 1<<(Dim2xSubXSSBreakout-24) |
		1<<(DimPrimPathTraversal-24)
	if !singleFamily(v[:], allowedXMLFamilyMask) {
		return false
	}

	id, fl := &e.ids, &e.flags
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			break
		}
		if acts.Slot(tr, e.slots.arithProbeScore) != 0 ||
			acts.Flag(tr, fl.xxeActive) ||
			acts.Flag(tr, fl.hardXXE) ||
			acts.Flag(tr, fl.hardXSS) ||
			acts.Flag(tr, fl.inlineTagOnEvent) ||
			acts.Flag(tr, fl.xmlNsScriptSink) ||
			acts.Flag(tr, fl.vbsOrDataHTML) ||
			acts.Flag(tr, fl.oastCanaryHost) ||
			acts.Flag(tr, fl.sstiDoubleBraceGadget) ||
			acts.Flag(tr, fl.hardSSTIStandalone) ||
			acts.Flag(tr, fl.hardSQLCore) ||
			acts.Flag(tr, fl.commandAction) ||
			acts.Flag(tr, fl.hardCmdUnix) ||
			acts.Flag(tr, fl.hardCmdWin) ||
			acts.Flag(tr, fl.sensFileAnyHit) ||
			acts.Flag(tr, fl.highRiskFile) ||
			acts.Flag(tr, fl.maskedSystemPath) {
			return false
		}
		if acts.Chain(tr, id.xxePHPFilter).Hits != 0 ||
			acts.Chain(tr, id.xssScriptOpen).Hits != 0 ||
			acts.Chain(tr, id.xssEventAttr).Hits != 0 ||
			acts.Chain(tr, id.xssDangerTagSink).Hits != 0 ||
			acts.Chain(tr, id.xssDOMSink).Hits != 0 ||
			acts.Chain(tr, id.xssDirectCall).Hits != 0 ||
			acts.Chain(tr, id.xssPseudoProto).Hits != 0 ||
			acts.Chain(tr, id.jndiLookup).Hits != 0 ||
			acts.Chain(tr, id.pathSensitiveFile).Hits != 0 ||
			acts.Chain(tr, id.cmdShellExec).Hits != 0 ||
			acts.Chain(tr, id.cmdSubshell).Hits != 0 ||
			acts.Chain(tr, id.cmdWinPS).Hits != 0 ||
			acts.Chain(tr, id.webshellExecIn).Hits != 0 ||
			acts.Chain(tr, id.webshellExecBare).Hits != 0 ||
			acts.Chain(tr, id.webshellPHP).Hits != 0 ||
			acts.Chain(tr, id.sqlSelectFrom).Hits != 0 ||
			acts.Chain(tr, id.sqlUnionCore).Hits != 0 ||
			acts.Chain(tr, id.sqlQuoteTaut).Hits != 0 ||
			acts.Chain(tr, id.sqlBareTaut).Hits != 0 ||
			acts.Chain(tr, id.sqlTimeBlind).Hits != 0 ||
			acts.Chain(tr, id.sqlTimeDirect).Hits != 0 ||
			acts.Chain(tr, id.sqlErrorSys).Hits != 0 {
			return false
		}
	}

	if st.HasDecoded && st.HTMLEntCount > 0 {
		if mfDec, ok := httpMarkupDocPlan.EvalOn(out, ragel.ViewSpec{Kind: ragel.ViewDecoded, MaxBytes: 16384}); ok && (mfDec.HasDisallowedDoc || mfDec.HasEventAttr || mfDec.HasUnsafeAttrVal || mfDec.HasFlaggedTag) {
			return false
		}
	}
	vs := ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 16384}
	if m.container == httpJSON && st.URLEncBytes == 0 && st.HTMLEntCount == 0 && maskHas(&st.RawByteMask, '\\') {
		vs = ragel.ViewSpec{Kind: ragel.ViewJSON, JSONStrict: true, MaxBytes: 16384}
	} else if st.HasDecoded && st.HTMLEntCount == 0 {
		vs = ragel.ViewSpec{Kind: ragel.ViewDecoded, MaxBytes: 16384}
	}
	mf, ok := httpMarkupDocPlan.EvalOn(out, vs)
	return ok && mf.BalancedXML
}

var activeMarkupTerms = compileTerms(
	"<!doctype", "<!entity", "<!element", "<!attlist", "<![cdata[", "xi:include", "xinclude",
	":include", ":import", "schemalocation", "nonamespaceschemalocation", "xsl:", "xslt",
	"xml-stylesheet", "system ", "system\t", "system\"", "system'", "public ", "public\"",
	"public'", "file:", "expect:", "php:", "gopher:", "jar:", "netdoc:", "data:text/html",
	"data:application", "javascript:", "vbscript:", "<script", "<svg", "<iframe", "<img", "<body",
	"<embed", "<object", "<applet", "<meta", "<link", "<style", "<form", "<input", "<math",
	"<details", "<video", "<audio", "<marquee", "<bean", "dynamic-proxy", "objectdataprovider",
)

var attributeActionsTerms = compileTerms("javascript:", "vbscript:", "data:", "file:", "expect:", "php:", "gopher:", "jar:")

func verifiedInertCodeConfigSnippet(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, f httpParamRef, m *httpFieldMeta, e *payloadRulesEngine, v *PVec2x) bool {
	rawWidth := out.Width()
	customHeader := f.loc == LocHeader && !reservedHTTPKey([]byte(f.name))
	percentCarrier := f.loc == LocQuery || (f.loc == LocBody && m.container == httpForm) ||
		((f.loc == LocCookie || customHeader) && (st.URLEncBytes > 0 || st.RawDecodeFlags&ragel.DecodeFlagPercentU != 0))
	if (f.loc != LocBody && f.loc != LocQuery && f.loc != LocCookie && !customHeader) || m.component != httpValueOnly ||
		m.truncated || m.broken || m.conflict || m.overflow || m.identifier || m.filename || m.noTrack ||
		(percentCarrier && m.invalidEscapes != 0) || (!percentCarrier && st.RawDecodeFlags&ragel.DecodeFlagPercentHex != 0) ||
		isNavigationTarget(f.name) {
		return false
	}
	hexEscBad := st.HexUniEsc != 0 && (m.container != httpJSON || st.RawDecodeFlags&ragel.DecodeFlagUnsafeUnicodeEsc != 0)
	if !isFullFieldScanMeta(rawWidth, f, m, st) || st.BytesTotal < 24 || st.BytesTotal > 8192 ||
		!st.ValidUTF8 || st.NullBytes != 0 || st.B64Len != 0 ||
		st.EvasionUnicodeHits != 0 || st.BidiMarkHits != 0 || hexEscBad {
		return false
	}
	const allowedDecodeCtrls = uint64((1 << '\t') | (1 << '\n') | (1 << '\r'))
	if st.HasDecoded {
		if st.NormLen <= 0 || !st.NormValidUTF8 || st.NestedLayers > 1 ||
			(st.NormByteMask[0]&0xffffffff)&^allowedDecodeCtrls != 0 || st.NormByteMask[1]>>63 != 0 ||
			(percentCarrier && hasSelectivePctAlnumStats(st)) || st.NormDecodeFlags&ragel.DecodeFlagPercentHex != 0 {
			return false
		}
	}

	id, fl := &e.ids, &e.flags
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			break
		}
		if acts.Slot(tr, e.slots.arithProbeScore) != 0 ||
			acts.Flag(tr, fl.hardJavaSorted) ||
			acts.Flag(tr, fl.hardFastjsonType) ||
			acts.Flag(tr, fl.hardFastjsonPkg) ||
			acts.Flag(tr, fl.hardDeserPHPPy) ||
			acts.Flag(tr, fl.hardXSS) ||
			acts.Flag(tr, fl.xxeActive) ||
			acts.Flag(tr, fl.hardXXE) ||
			acts.Flag(tr, fl.hardSQLCore) ||
			acts.Flag(tr, fl.hardCmdUnix) ||
			acts.Flag(tr, fl.hardCmdWin) ||
			acts.Flag(tr, fl.commandAction) ||
			acts.Flag(tr, fl.sensFileAnyHit) ||
			acts.Flag(tr, fl.highRiskFile) ||
			acts.Flag(tr, fl.maskedSystemPath) ||
			acts.Flag(tr, fl.oastCanaryHost) {
			return false
		}
		if acts.Chain(tr, id.xssScriptOpen).Hits != 0 ||
			acts.Chain(tr, id.xssEventAttr).Hits != 0 ||
			acts.Chain(tr, id.xssDangerTagSink).Hits != 0 ||
			acts.Chain(tr, id.xssDOMSink).Hits != 0 ||
			acts.Chain(tr, id.xssDirectCall).Hits != 0 ||
			acts.Chain(tr, id.xssPseudoProto).Hits != 0 ||
			acts.Chain(tr, id.jndiLookup).Hits != 0 ||
			acts.Chain(tr, id.pathSensitiveFile).Hits != 0 ||
			acts.Chain(tr, id.cmdShellExec).Hits != 0 ||
			acts.Chain(tr, id.cmdSubshell).Hits != 0 ||
			acts.Chain(tr, id.cmdWinPS).Hits != 0 ||
			acts.Chain(tr, id.webshellExecIn).Hits != 0 ||
			acts.Chain(tr, id.webshellExecBare).Hits != 0 ||
			acts.Chain(tr, id.webshellPHP).Hits != 0 {
			return false
		}
	}

	vs := ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 8192}
	if m.container == httpJSON && st.URLEncBytes == 0 && st.HTMLEntCount == 0 && maskHas(&st.RawByteMask, '\\') {
		vs = ragel.ViewSpec{Kind: ragel.ViewJSON, JSONStrict: true, MaxBytes: 8192}
	} else if st.HasDecoded {
		vs = ragel.ViewSpec{Kind: ragel.ViewDecoded, MaxBytes: 8192}
	}
	lf, ok := ragel.EvalLineDocOn(out, vs, expressionEffectsTerms)
	hasJS := false
	if ok && lf.PlainCodeJSExpr && rawWidth <= 512 {
		if req, okR := out.RescanViews().MatchViewMask(vs, jsExprRequiredMask); okR && req[0] != 0 {
			hasJS = true
		}
	}
	lfCfg, okCfg := ragel.EvalLineDocOn(out, vs, projectPathsTerms)
	hasCfg := false
	if okCfg && lfCfg.BalancedJSONObj && !lfCfg.HasForbidden && rawWidth >= 32 && rawWidth <= 4096 &&
		(vs.Kind == ragel.ViewJSON || !maskHas(&st.RawByteMask, '\\')) {
		if req, okR := out.RescanViews().MatchViewMask(vs, jsonCfgRequiredMask); okR && req[0]&0x7 == 0x7 && req[0]&0x8 != 0 {
			hasCfg = true
		}
	}

	const jsExprMask = 1<<(DimPrimDeserMagic-24) | 1<<(Dim2xSubDeserJavaJSON-24) |
		1<<(Dim2xFormatProtoAnomaly-24) |
		1<<(DimPrimXSSTagDOM-24) | 1<<(Dim2xSubXSSBreakout-24)
	if singleFamily(v[:], jsExprMask) && hasJS {
		return true
	}

	const pathOnlyMask = 1 << (DimPrimPathTraversal - 24)
	if singleFamily(v[:], pathOnlyMask) && hasCfg {
		return true
	}
	return false
}

var expressionEffectsTerms = compileTerms(
	"constructor", "prototype", "process", "require", "import", "eval", "function(",
	"new function", "child_process", "exec", "spawn", "fetch", "xmlhttprequest", "document",
	"window", "globalthis", "alert", "prompt", "confirm", "assign", "setprototypeof", "reflect",
	"http:", "https:", "javascript:",
)

var jsExprRequiredMask = func() *ragel.LiteralMask {
	m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "=>"},
		{Bit: 0, Text: "get __proto__("},
		{Bit: 0, Text: "set __proto__("},
	})
	if err != nil {
		panic(err)
	}
	return m
}()

var jsonCfgRequiredMask = func() *ragel.LiteralMask {
	m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: `"extends"`},
		{Bit: 1, Text: "tsconfig"},
		{Bit: 2, Text: ".json"},
		{Bit: 3, Text: `"include"`},
		{Bit: 3, Text: `"exclude"`},
		{Bit: 3, Text: `"compileroptions"`},
		{Bit: 3, Text: `"references"`},
	})
	if err != nil {
		panic(err)
	}
	return m
}()

var projectPathsTerms = compileTerms(
	"/etc", "/proc", "/var", "/usr", "/root", "/home", "/tmp", "passwd", "shadow", "win.ini",
	"boot.ini", "web.config", ".env", "id_rsa", "authorized_keys", "hosts",
)

