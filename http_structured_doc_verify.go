//go:build minirehs_regions

package secvec

import (
	"bytes"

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
		if mfDec, ok := out.EvalTagMarkupDoc(ragel.ViewSpec{Kind: ragel.ViewDecoded, MaxBytes: 16384}, httpMarkupDocPlan); ok && (mfDec.HasDisallowedDoc || mfDec.HasEventAttr || mfDec.HasUnsafeAttrVal || mfDec.HasFlaggedTag) {
			return false
		}
	}
	vs := ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 16384}
	if m.container == httpJSON && st.URLEncBytes == 0 && st.HTMLEntCount == 0 && maskHas(&st.RawByteMask, '\\') {
		vs = ragel.ViewSpec{Kind: ragel.ViewJSON, JSONStrict: true, MaxBytes: 16384}
	} else if st.HasDecoded && st.HTMLEntCount == 0 {
		vs = ragel.ViewSpec{Kind: ragel.ViewDecoded, MaxBytes: 16384}
	}
	mf, ok := out.EvalTagMarkupDoc(vs, httpMarkupDocPlan)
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

func hasActiveXMLOrHTMLConstruct(b []byte) bool {
	return activeMarkupTerms.ContainsAny(b)
}

func hasSlashAdjacentDotDot(b []byte) bool {
	for i := 0; i+1 < len(b); i++ {
		if b[i] != '.' || b[i+1] != '.' {
			continue
		}
		if (i > 0 && (b[i-1] == '/' || b[i-1] == '\\')) ||
			(i+2 < len(b) && (b[i+2] == '/' || b[i+2] == '\\')) {
			return true
		}
	}
	return false
}

func isXMLNameStartByte(c byte) bool {
	return isASCIIAlphaByte(c) || c == '_'
}

func isXMLNameByte(c byte) bool {
	return isASCIIAlphaByte(c) || jsonDigit(c) || c == '_' || c == '-' || c == '.' || c == ':'
}

func checkInertXMLDocumentAST(view []byte) bool {
	b := trimASCIISpaceBytes(view)
	n := len(b)
	if n < 16 || n > 16384 || b[0] != '<' || b[n-1] != '>' {
		return false
	}
	if hasActiveXMLOrHTMLConstruct(b) || hasSlashAdjacentDotDot(b) {
		return false
	}

	var stack [32][]byte
	depth := 0
	elements := 0
	rootClosed := false
	i := 0

	// Optional leading <?xml ... ?> prolog declaration.
	if n >= 7 && b[0] == '<' && b[1] == '?' &&
		asciiLowerLUT[b[2]] == 'x' && asciiLowerLUT[b[3]] == 'm' && asciiLowerLUT[b[4]] == 'l' &&
		(b[5] == ' ' || b[5] == '\t' || b[5] == '\r' || b[5] == '\n') {
		end := bytes.Index(b[6:], []byte("?>"))
		if end < 0 {
			return false
		}
		if !validateXMLAttributes(b[6 : 6+end]) {
			return false
		}
		i = 6 + end + 2
	}

	for i < n {
		if b[i] != '<' {
			if depth == 0 && b[i] != ' ' && b[i] != '\t' && b[i] != '\r' && b[i] != '\n' {
				return false
			}
			i++
			continue
		}
		if i+1 >= n {
			return false
		}
		if b[i+1] == '?' {
			// Disallow arbitrary processing instructions beyond leading <?xml ... ?>.
			return false
		}
		if b[i+1] == '!' {
			// Permit well-formed <!-- ... --> comments only; reject DTD/CDATA/other declarations.
			if i+4 >= n || b[i+2] != '-' || b[i+3] != '-' {
				return false
			}
			end := bytes.Index(b[i+4:], []byte("-->"))
			if end < 0 {
				return false
			}
			i += 4 + end + 3
			continue
		}
		if b[i+1] == '/' {
			if depth == 0 {
				return false
			}
			j := i + 2
			if j >= n || !isXMLNameStartByte(b[j]) {
				return false
			}
			nameStart := j
			for j < n && isXMLNameByte(b[j]) {
				j++
			}
			name := b[nameStart:j]
			for j < n && (b[j] == ' ' || b[j] == '\t' || b[j] == '\r' || b[j] == '\n') {
				j++
			}
			if j >= n || b[j] != '>' || !bytes.Equal(stack[depth-1], name) {
				return false
			}
			depth--
			if depth == 0 {
				rootClosed = true
			}
			i = j + 1
			continue
		}
		if rootClosed || !isXMLNameStartByte(b[i+1]) {
			return false
		}
		j := i + 1
		for j < n && isXMLNameByte(b[j]) {
			j++
		}
		name := b[i+1 : j]
		// Scan tag attribute section up to unquoted '>'.
		attrStart := j
		var quote byte
		for j < n {
			ch := b[j]
			if quote != 0 {
				if ch == quote {
					quote = 0
				} else if ch == '<' {
					return false
				}
				j++
				continue
			}
			if ch == '"' || ch == '\'' {
				quote = ch
				j++
				continue
			}
			if ch == '<' {
				return false
			}
			if ch == '>' {
				break
			}
			j++
		}
		if j >= n || quote != 0 {
			return false
		}
		attrEnd := j
		selfClosing := false
		if attrEnd > attrStart && b[attrEnd-1] == '/' {
			selfClosing = true
			attrEnd--
		}
		if !validateXMLAttributes(b[attrStart:attrEnd]) {
			return false
		}
		elements++
		if selfClosing {
			if depth == 0 {
				rootClosed = true
			}
		} else {
			if depth >= len(stack) {
				return false
			}
			stack[depth] = name
			depth++
		}
		i = j + 1
	}

	return elements > 0 && depth == 0 && rootClosed
}

var (
	attributeRolesTerms   = compileTerms("srcdoc", "xlink:href", "schemalocation", "nonamespaceschemalocation")
	attributeActionsTerms = compileTerms("javascript:", "vbscript:", "data:", "file:", "expect:", "php:", "gopher:", "jar:")
)

func validateXMLAttributes(attrs []byte) bool {
	i, n := 0, len(attrs)
	for i < n {
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n {
			break
		}
		if !isXMLNameStartByte(attrs[i]) {
			return false
		}
		nameStart := i
		for i < n && isXMLNameByte(attrs[i]) {
			i++
		}
		attrName := attrs[nameStart:i]
		if len(attrName) >= 4 && asciiLowerLUT[attrName[0]] == 'o' && asciiLowerLUT[attrName[1]] == 'n' &&
			bytes.IndexByte(attrName, ':') < 0 {
			return false
		}
		if attributeRolesTerms.ContainsAny(attrName) {
			return false
		}
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n || attrs[i] != '=' {
			return false
		}
		i++
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n || (attrs[i] != '"' && attrs[i] != '\'') {
			return false
		}
		q := attrs[i]
		i++
		valStart := i
		for i < n && attrs[i] != q {
			if attrs[i] == '<' {
				return false
			}
			i++
		}
		if i >= n {
			return false
		}
		val := attrs[valStart:i]
		if attributeActionsTerms.ContainsAny(val) {
			return false
		}
		i++
	}
	return true
}

// verifiedInertCodeConfigSnippet verifies parenthesized ES6 arrow/object-method
// syntax literals (e.g. parser AST test expressions containing __proto__ keys
// with zero execution/prototype-chain sinks) and clean relative-path JSON
// project config files (such as tsconfig.json "extends": "../../../tsconfig.json").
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
	lf, ok := out.EvalLineDoc(vs, expressionEffectsTerms)
	hasJS := false
	if ok && lf.PlainCodeJSExpr && rawWidth <= 512 {
		if req, okR := out.MatchViewMask(vs, jsExprRequiredMask); okR && req[0] != 0 {
			hasJS = true
		}
	}
	lfCfg, okCfg := out.EvalLineDoc(vs, projectPathsTerms)
	hasCfg := false
	if okCfg && lfCfg.BalancedJSONObj && !lfCfg.HasForbidden && rawWidth >= 32 && rawWidth <= 4096 &&
		(vs.Kind == ragel.ViewJSON || !maskHas(&st.RawByteMask, '\\')) {
		if req, okR := out.MatchViewMask(vs, jsonCfgRequiredMask); okR && req[0]&0x7 == 0x7 && req[0]&0x8 != 0 {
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

func checkBalancedDelimsAndQuotes(b []byte) bool {
	var stack [32]byte
	depth := 0
	var quote byte
	for i := 0; i < len(b); i++ {
		ch := b[i]
		if quote != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == '`' {
			return false
		}
		switch ch {
		case '(', '{', '[':
			if depth >= len(stack) {
				return false
			}
			stack[depth] = ch
			depth++
		case ')':
			if depth == 0 || stack[depth-1] != '(' {
				return false
			}
			depth--
		case '}':
			if depth == 0 || stack[depth-1] != '{' {
				return false
			}
			depth--
		case ']':
			if depth == 0 || stack[depth-1] != '[' {
				return false
			}
			depth--
		}
	}
	return quote == 0 && depth == 0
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

func checkInertParenthesizedJSExpr(view []byte) bool {
	b := trimASCIISpaceBytes(view)
	if len(b) < 24 || len(b) > 512 || b[0] != '(' || (b[len(b)-1] != '}' && b[len(b)-1] != ')') {
		return false
	}
	if !bytes.Contains(b, []byte("=>")) && !bytes.Contains(b, []byte("get __proto__(")) && !bytes.Contains(b, []byte("set __proto__(")) {
		return false
	}
	if expressionEffectsTerms.ContainsAny(b) {
		return false
	}
	return checkBalancedDelimsAndQuotes(b)
}

var projectPathsTerms = compileTerms(
	"/etc", "/proc", "/var", "/usr", "/root", "/home", "/tmp", "passwd", "shadow", "win.ini",
	"boot.ini", "web.config", ".env", "id_rsa", "authorized_keys", "hosts",
)

func checkInertJSONProjectConfig(view []byte) bool {
	b := trimASCIISpaceBytes(view)
	if len(b) < 32 || len(b) > 4096 || b[0] != '{' || b[len(b)-1] != '}' {
		return false
	}
	if bytes.IndexByte(b, '\\') >= 0 || !bytes.Contains(b, []byte(`"extends"`)) ||
		!(bytes.Contains(b, []byte(`"include"`)) || bytes.Contains(b, []byte(`"exclude"`)) ||
			bytes.Contains(b, []byte(`"compilerOptions"`)) || bytes.Contains(b, []byte(`"references"`))) {
		return false
	}
	if projectPathsTerms.ContainsAny(b) {
		return false
	}
	if !bytes.Contains(b, []byte("tsconfig")) || !bytes.Contains(b, []byte(".json")) {
		return false
	}
	return checkBalancedDelimsAndQuotes(b)
}
