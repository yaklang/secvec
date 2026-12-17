//go:build minirehs_regions

package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
)

type templateBlockKind uint8

const (
	tmplBlockNone templateBlockKind = iota
	tmplBlockBlock
	tmplBlockIf
	tmplBlockFor
	tmplBlockMacro
	tmplBlockFilter
	tmplBlockApply
	tmplBlockSet
	tmplBlockCapture
	tmplBlockTablerow
	tmplBlockCase
	tmplBlockVerbatim
	tmplBlockRaw
	tmplBlockAutoescape
	tmplBlockSpaceless
	tmplBlockWith
	tmplBlockIfchanged
	tmplBlockIfequal
	tmplBlockIfnotequal
	tmplBlockComment
	tmplBlockUnless
	tmplBlockEmbed
	tmplBlockCache
	tmplBlockTrans
	tmplBlockBlocktrans
	tmplBlockSandbox
)

// verifiedDeclarativeTemplate verifies that an HTTP body or query value is a structurally
// well-formed, block-closed declarative template or i18n interpolation string with zero
// SSTI reflection/execution gadgets, zero active XSS sinks, zero completed SQL/command/XXE/SSRF
// exploit chains, and zero alphanumeric percent/unicode-escape evasion.
func verifiedDeclarativeTemplate(raw []byte, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, e *payloadRulesEngine, v *PVec2x) bool {
	urlCarrier := f.loc == LocQuery || m.container == httpForm
	customHeader := f.loc == LocHeader && !reservedHTTPKey([]byte(f.name))
	if (f.loc != LocBody && f.loc != LocQuery && !customHeader) || m.component != httpValueOnly ||
		m.truncated || m.broken || m.conflict || m.overflow || m.identifier || m.filename || m.noTrack ||
		(urlCarrier && m.invalidEscapes != 0) || (!urlCarrier && hasNonLiteralPercentHexEscape(raw)) ||
		isNavigationTarget(f.name) {
		return false
	}
	st := &sc.Stats
	hexEscBad := st.HexUniEsc != 0 && (m.container != httpJSON || hasUnsafeJSONUnicodeEscape(raw))
	if st.BytesTotal != len(f.value) || len(raw) != len(f.value) || st.BytesTotal < 4 || st.BytesTotal > 16384 ||
		!st.ValidUTF8 || st.NullBytes != 0 || st.B64Len != 0 ||
		st.EvasionUnicodeHits != 0 || st.BidiMarkHits != 0 || hexEscBad {
		return false
	}
	const allowedDecodeCtrls = uint64((1 << '\t') | (1 << '\n') | (1 << '\r'))
	if st.HasDecoded {
		if st.NormLen <= 0 || !st.NormValidUTF8 || st.NestedLayers > 2 ||
			(st.NestedLayers == 2 && hasNonLiteralPercentHexEscape(sc.NormBytes())) ||
			(st.NestedLayers <= 1 && hasNonLiteralPercentHexEscape(sc.NormBytes())) ||
			(st.NormByteMask[0]&0xffffffff)&^allowedDecodeCtrls != 0 || st.NormByteMask[1]>>63 != 0 ||
			(urlCarrier && hasPercentEncodedAlnum(raw)) {
			return false
		}
	}

	if sc.HasFlag(e.flags.sizedIcon) {
		return false
	}
	const allowedTemplateFamilyMask = 1<<(DimPrimTemplateExpr-24) | 1<<(Dim2xSubSSTIEngine-24) |
		1<<(DimPrimSQLDML-24) | 1<<(DimPrimSQLFunc-24) | 1<<(DimPrimTautology-24) | 1<<(Dim2xSubSQLiTimeError-24) |
		1<<(DimPrimXSSTagDOM-24) | 1<<(Dim2xSubXSSBreakout-24) | 1<<(DimPrimXXEEntity-24) |
		1<<(DimPrimPathTraversal-24)
	if !singleFamily(v[:], allowedTemplateFamilyMask) {
		return false
	}

	id, fl := &e.ids, &e.flags
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			break
		}
		if sc.TrackSlot(tr, e.slots.arithProbeScore) != 0 ||
			sc.TrackHasFlag(tr, fl.sstiDoubleBraceGadget) ||
			sc.TrackHasFlag(tr, fl.hardSSTIStandalone) ||
			sc.TrackHasFlag(tr, fl.oastCanaryHost) ||
			sc.TrackHasFlag(tr, fl.vbsOrDataHTML) ||
			sc.TrackHasFlag(tr, fl.hardXSS) ||
			sc.TrackHasFlag(tr, fl.inlineTagOnEvent) ||
			sc.TrackHasFlag(tr, fl.xmlNsScriptSink) ||
			sc.TrackHasFlag(tr, fl.xxeActive) ||
			sc.TrackHasFlag(tr, fl.hardXXE) ||
			sc.TrackHasFlag(tr, fl.hardSQLCore) ||
			sc.TrackHasFlag(tr, fl.sqlSleepCall) ||
			sc.TrackHasFlag(tr, fl.quotedMutation) ||
			sc.TrackHasFlag(tr, fl.commandAction) ||
			sc.TrackHasFlag(tr, fl.hardCmdUnix) ||
			sc.TrackHasFlag(tr, fl.hardCmdWin) ||
			sc.TrackHasFlag(tr, fl.sensFileAnyHit) ||
			sc.TrackHasFlag(tr, fl.highRiskFile) ||
			sc.TrackHasFlag(tr, fl.maskedSystemPath) {
			return false
		}
		if sc.TrackChainHits(tr, id.sqlSelectFrom) != 0 ||
			sc.TrackChainHits(tr, id.sqlUnionCore) != 0 ||
			sc.TrackChainHits(tr, id.sqlStackedDML) != 0 ||
			sc.TrackChainHits(tr, id.sqlQuoteTaut) != 0 ||
			sc.TrackChainHits(tr, id.sqlBareTaut) != 0 ||
			sc.TrackChainHits(tr, id.sqlTimeBlind) != 0 ||
			sc.TrackChainHits(tr, id.sqlTimeDirect) != 0 ||
			sc.TrackChainHits(tr, id.sqlErrorSys) != 0 ||
			sc.TrackChainHits(tr, id.sqlOrderBy) != 0 ||
			sc.TrackChainHits(tr, id.xssScriptOpen) != 0 ||
			sc.TrackChainHits(tr, id.xssEventAttr) != 0 ||
			sc.TrackChainHits(tr, id.xssDangerTagSink) != 0 ||
			sc.TrackChainHits(tr, id.xssDOMSink) != 0 ||
			sc.TrackChainHits(tr, id.xssDirectCall) != 0 ||
			sc.TrackChainHits(tr, id.xssPseudoProto) != 0 ||
			sc.TrackChainHits(tr, id.xxeEntitySys) != 0 ||
			sc.TrackChainHits(tr, id.xxePHPFilter) != 0 ||
			sc.TrackChainHits(tr, id.jndiLookup) != 0 ||
			sc.TrackChainHits(tr, id.webshellExecIn) != 0 ||
			sc.TrackChainHits(tr, id.webshellExecBare) != 0 ||
			sc.TrackChainHits(tr, id.webshellPHP) != 0 ||
			sc.TrackChainHits(tr, id.cmdShellExec) != 0 ||
			sc.TrackChainHits(tr, id.cmdSubshell) != 0 ||
			sc.TrackChainHits(tr, id.cmdWinPS) != 0 ||
			sc.TrackChainHits(tr, id.pathSensitiveFile) != 0 {
			return false
		}
	}

	var jsonBuf [4096]byte
	view := raw
	if m.container == httpJSON && st.URLEncBytes == 0 && st.HTMLEntCount == 0 && bytes.IndexByte(raw, '\\') >= 0 {
		var ok bool
		view, ok = unescapeJSONFieldView(raw, jsonBuf[:0])
		if !ok || hasNonLiteralPercentHexEscape(view) {
			return false
		}
	} else if st.HasDecoded && st.HTMLEntCount == 0 {
		view = sc.NormBytes()
	}
	if bytes.Contains(view, []byte("%25")) {
		if hasNonLiteralPercentHexEscape(view) {
			return false
		}
		view = collapseLiteralPercent25(view, jsonBuf[:0])
	}
	return checkDeclarativeTemplateAST(view, v[DimPrimPathTraversal] >= minHTTPValueRisk, st.HTMLEntCount > 0)
}

func unescapeJSONFieldView(raw []byte, dst []byte) ([]byte, bool) {
	if cap(dst) < len(raw) {
		if len(raw) > 16384 {
			return nil, false
		}
		dst = make([]byte, 0, len(raw))
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			dst = append(dst, raw[i])
			continue
		}
		if i+1 >= len(raw) {
			return nil, false
		}
		i++
		switch raw[i] {
		case '"', '\\', '/':
			dst = append(dst, raw[i])
		case 'n':
			dst = append(dst, '\n')
		case 'r':
			dst = append(dst, '\r')
		case 't':
			dst = append(dst, '\t')
		case 'u':
			if i+4 >= len(raw) || !isHexChar(raw[i+1]) || !isHexChar(raw[i+2]) || !isHexChar(raw[i+3]) || !isHexChar(raw[i+4]) {
				return nil, false
			}
			hi := (decodeHexNibble(raw[i+1]) << 4) | decodeHexNibble(raw[i+2])
			lo := (decodeHexNibble(raw[i+3]) << 4) | decodeHexNibble(raw[i+4])
			if hi != 0 || lo < 0x20 || lo >= 0x7f || isASCIIAlphaByte(lo) || jsonDigit(lo) ||
				lo == '_' || lo == '"' || lo == '\'' || lo == '`' || lo == '\\' {
				return nil, false
			}
			dst = append(dst, lo)
			i += 4
		default:
			return nil, false
		}
	}
	return dst, true
}

func hasUnsafeJSONUnicodeEscape(raw []byte) bool {
	for i := 0; i+5 < len(raw); i++ {
		if raw[i] != '\\' || (raw[i+1] != 'u' && raw[i+1] != 'U') {
			continue
		}
		if !isHexChar(raw[i+2]) || !isHexChar(raw[i+3]) || !isHexChar(raw[i+4]) || !isHexChar(raw[i+5]) {
			return true
		}
		hi := (decodeHexNibble(raw[i+2]) << 4) | decodeHexNibble(raw[i+3])
		lo := (decodeHexNibble(raw[i+4]) << 4) | decodeHexNibble(raw[i+5])
		// Only permit non-alphanumeric, non-quote, non-backslash printable ASCII punctuation escapes (e.g. \u003c, \u003e, \u0026).
		if hi != 0 || lo < 0x20 || lo >= 0x7f || isASCIIAlphaByte(lo) || jsonDigit(lo) ||
			lo == '_' || lo == '"' || lo == '\'' || lo == '`' || lo == '\\' {
			return true
		}
	}
	return false
}

func hasPercentHexEscape(b []byte) bool {
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' && isHexChar(b[i+1]) && isHexChar(b[i+2]) {
			return true
		}
	}
	return false
}

func hasNonLiteralPercentHexEscape(b []byte) bool {
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' && isHexChar(b[i+1]) && isHexChar(b[i+2]) {
			if b[i+1] != '2' || b[i+2] != '5' {
				return true
			}
		}
	}
	return false
}

func collapseLiteralPercent25(b []byte, dst []byte) []byte {
	if cap(dst) < len(b) {
		dst = make([]byte, 0, len(b))
	}
	for i := 0; i < len(b); i++ {
		if i+2 < len(b) && b[i] == '%' && b[i+1] == '2' && b[i+2] == '5' {
			dst = append(dst, '%')
			i += 2
			continue
		}
		dst = append(dst, b[i])
	}
	return dst
}

func hasPercentEncodedAlnum(raw []byte) bool {
	for i := 0; i+2 < len(raw); i++ {
		if raw[i] != '%' || !isHexChar(raw[i+1]) || !isHexChar(raw[i+2]) {
			continue
		}
		b := (decodeHexNibble(raw[i+1]) << 4) | decodeHexNibble(raw[i+2])
		if isASCIIAlphaByte(b) || jsonDigit(b) {
			return true
		}
	}
	return false
}

func decodeHexNibble(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	}
	return 0
}

func checkDeclarativeTemplateAST(view []byte, checkPartialPaths bool, hasHTMLEntities bool) bool {
	n := len(view)
	if n < 4 || n > 16384 {
		return false
	}
	if containsAnyFold(view,
		"<#assign", "<#import", "<#global", "?new(", "?api",
		"{php}", "{$smarty", "<%@", "<%!",
		"${", "#{", "@{", "%x(", "<!entity") {
		return false
	}
	for i := 0; i+2 < n; i++ {
		if view[i] == '*' && view[i+1] == '{' && view[i+2] != '{' && view[i+2] != '%' && view[i+2] != '#' {
			return false
		}
	}

	var blockStack [24]templateBlockKind
	stackDepth := 0
	curlyTags := 0
	curlyExprs := 0
	curlyBlocks := 0
	curlyComments := 0
	bareCallExprs := 0
	hasDisplayHelper := false
	hasDotContext := false
	hasOutsideBackslash := false
	emptyTrimExprs := 0
	ejsTags := 0
	hasIdentInExpr := false
	outsideAlphaRuns := 0
	inOutsideAlpha := false

	i := 0
	for i < n {
		topBlock := tmplBlockNone
		if stackDepth > 0 {
			topBlock = blockStack[stackDepth-1]
		}
		if topBlock == tmplBlockVerbatim || topBlock == tmplBlockRaw || topBlock == tmplBlockComment {
			if view[i] == '{' && i+1 < n && view[i+1] == '%' {
				end := findTemplateTagClose(view[i+2:], '%', '}')
				if end < 0 {
					return false
				}
				body := view[i+2 : i+2+end]
				if hasTemplateExploitToken(body) {
					return false
				}
				if !validateCurlyStmtTag(body, &blockStack, &stackDepth, checkPartialPaths) {
					return false
				}
				curlyTags++
				i += 2 + end + 2
				continue
			}
			if view[i] == '{' && i+1 < n && view[i+1] == '{' {
				end := findCurlyExprClose(view[i+2:], false)
				if end >= 0 && hasTemplateExploitToken(view[i+2:i+2+end]) {
					return false
				}
			}
			i++
			continue
		}

		if view[i] == '-' && i+12 < n && bytes.HasPrefix(view[i:], []byte("--TEMPLATE(")) {
			if stackDepth != 0 {
				return false
			}
		}

		if view[i] == '{' && i+1 < n && view[i+1] == '#' {
			inOutsideAlpha = false
			end := bytes.Index(view[i+2:], []byte("#}"))
			if end < 0 || hasTemplateExploitToken(view[i+2:i+2+end]) {
				return false
			}
			curlyComments++
			i += 2 + end + 2
			continue
		}
		if view[i] == '{' && i+1 < n && view[i+1] == '%' {
			inOutsideAlpha = false
			end := findTemplateTagClose(view[i+2:], '%', '}')
			if end < 0 {
				return false
			}
			body := view[i+2 : i+2+end]
			if !validateCurlyStmtTag(body, &blockStack, &stackDepth, checkPartialPaths) {
				return false
			}
			curlyTags++
			i += 2 + end + 2
			continue
		}
		if view[i] == '{' && i+1 < n && view[i+1] == '{' {
			inOutsideAlpha = false
			triple := i+2 < n && view[i+2] == '{'
			openLen := 2
			if triple {
				openLen = 3
			}
			end := findCurlyExprClose(view[i+openLen:], triple)
			if end < 0 {
				return false
			}
			body := view[i+openLen : i+openLen+end]
			tDot, _ := trimTemplateTagModifiers(body)
			if len(tDot) == 1 && tDot[0] == '.' {
				hasDotContext = true
			}
			hasID, emptyTrim, isBlock, isBareCall, isDispHelper, ok := validateCurlyExprTag(body, &blockStack, &stackDepth, checkPartialPaths)
			if !ok {
				return false
			}
			if hasID {
				hasIdentInExpr = true
			}
			if emptyTrim {
				emptyTrimExprs++
			}
			if isBlock {
				curlyBlocks++
			}
			if isBareCall {
				bareCallExprs++
			}
			if isDispHelper {
				hasDisplayHelper = true
			}
			curlyExprs++
			i += openLen + end + openLen
			continue
		}
		if view[i] == '%' && i+1 < n && view[i+1] == '}' {
			return false
		}
		if view[i] == '<' && i+1 < n && view[i+1] == '%' {
			inOutsideAlpha = false
			end := findTemplateTagClose(view[i+2:], '%', '>')
			if end < 0 {
				return false
			}
			body := view[i+2 : i+2+end]
			if !validateEJSTagBody(body, checkPartialPaths) {
				return false
			}
			ejsTags++
			hasIdentInExpr = true
			i += 2 + end + 2
			continue
		}
		if view[i] == '%' && i+1 < n && view[i+1] == '>' {
			return false
		}
		if checkPartialPaths && view[i] == '.' && i+1 < n && view[i+1] == '.' &&
			((i > 0 && (view[i-1] == '/' || view[i-1] == '\\')) || (i+2 < n && (view[i+2] == '/' || view[i+2] == '\\'))) {
			return false
		}
		if view[i] == '\\' {
			hasOutsideBackslash = true
		}
		if isASCIIAlphaByte(view[i]) {
			if !inOutsideAlpha {
				outsideAlphaRuns++
				inOutsideAlpha = true
			}
		} else {
			inOutsideAlpha = false
		}
		i++
	}

	if curlyTags+curlyExprs+curlyComments+ejsTags == 0 || stackDepth != 0 {
		return false
	}
	hasBlocks := curlyTags > 0 || ejsTags > 0 || curlyBlocks > 0
	if !hasBlocks {
		if hasHTMLEntities || hasOutsideBackslash || hasDisplayHelper {
			return false
		}
		if bareCallExprs > 0 && curlyExprs == 1 && outsideAlphaRuns == 0 {
			return false
		}
	}
	multiLineExprSuite := curlyExprs >= 3 && bytes.IndexByte(view, '\n') >= 0
	if !hasBlocks && !hasIdentInExpr && !multiLineExprSuite &&
		!(emptyTrimExprs > 0 && outsideAlphaRuns >= 4) &&
		!(hasDotContext && outsideAlphaRuns >= 3) &&
		!(curlyComments > 0 && curlyExprs == 0 && outsideAlphaRuns >= 3) {
		return false
	}
	return true
}

func findTemplateTagClose(b []byte, c1, c2 byte) int {
	var quote byte
	inLineComment := false
	for i := 0; i+1 < len(b); i++ {
		if c1 == '%' && c2 == '>' && quote == 0 && b[i] == '%' && b[i+1] == '>' {
			return i
		}
		if c1 == '%' && c2 == '>' && quote == 0 && i+2 < len(b) && (b[i] == '-' || b[i] == '_') && b[i+1] == '%' && b[i+2] == '>' {
			return i + 1
		}
		ch := b[i]
		if inLineComment {
			if ch == '\n' {
				inLineComment = false
			}
			continue
		}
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
		if c1 == '%' && c2 == '>' && ch == '/' && b[i+1] == '/' {
			inLineComment = true
			i++
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == c1 && b[i+1] == c2 {
			return i
		}
	}
	return -1
}

func findCurlyExprClose(b []byte, triple bool) int {
	var quote byte
	braceDepth := 0
	for i := 0; i+1 < len(b); i++ {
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
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if triple {
			if i+2 < len(b) && ch == '}' && b[i+1] == '}' && b[i+2] == '}' && braceDepth == 0 {
				return i
			}
		} else if ch == '}' && b[i+1] == '}' && braceDepth == 0 {
			return i
		}
		if ch == '{' {
			braceDepth++
		} else if ch == '}' && braceDepth > 0 {
			braceDepth--
		}
	}
	return -1
}

func hasTemplateExploitToken(body []byte) bool {
	if bytes.Contains(body, []byte("__")) {
		return true
	}
	if containsAnyFold(body,
		"_self.env", "_context", "_charset",
		"self.module", "self.template", "self.context", "self.attr",
		"request.application", "config.items", "config.iteritems",
		"getclass", ".class.", "classloader", "forname",
		"runtime", "processbuilder", "subprocess", "os.popen", "os.system",
		".popen(", "passthru", "shell_exec", "call_user_func", "registerundefined",
		"|map(", "|filter(", "|reduce(", "|sort(", "|attr(",
		"exec(", "system(", "eval(", "cycler", "lipsum", "joiner") {
		return true
	}
	for i := 0; i < len(body); i++ {
		if body[i] != '*' {
			continue
		}
		l := i - 1
		for l >= 0 && (body[l] == ' ' || body[l] == '\t') {
			l--
		}
		r := i + 1
		for r < len(body) && (body[r] == ' ' || body[r] == '\t') {
			r++
		}
		if l >= 0 && r < len(body) {
			leftLit := jsonDigit(body[l]) || body[l] == '\'' || body[l] == '"'
			rightLit := jsonDigit(body[r]) || body[r] == '\'' || body[r] == '"'
			if leftLit && rightLit {
				return true
			}
		}
	}
	return false
}

func trimTemplateTagModifiers(b []byte) ([]byte, bool) {
	b = trimASCIISpaceBytes(b)
	hadMod := false
	if len(b) > 0 && (b[0] == '-' || b[0] == '+' || b[0] == '~') {
		b = b[1:]
		hadMod = true
	}
	if len(b) > 0 && (b[len(b)-1] == '-' || b[len(b)-1] == '+' || b[len(b)-1] == '~') {
		b = b[:len(b)-1]
		hadMod = true
	}
	return trimASCIISpaceBytes(b), hadMod
}

func isSafeSingleRelativePartialArg(body []byte, allowIncludeCall bool) bool {
	if !bytes.Contains(body, []byte("..")) {
		return true
	}
	if !allowIncludeCall {
		return false
	}
	if bytes.Count(body, []byte("..")) > 1 || bytes.Contains(body, []byte(`\`)) ||
		containsAnyFold(body, "/etc/", "/proc/", "/var/", "/root/", ".env", "passwd", "shadow", "win.ini", "web.config") {
		return false
	}
	idx := bytes.Index(body, []byte(".."))
	if idx <= 0 || idx+2 >= len(body) || body[idx+2] != '/' {
		return false
	}
	var quote byte
	for i := 0; i < len(body); i++ {
		ch := body[i]
		if quote != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if i == idx {
				return true
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
		}
	}
	return false
}

func validateCurlyExprTag(body []byte, stack *[24]templateBlockKind, depth *int, checkPartialPaths bool) (hasIdent, emptyTrim, isBlock, isBareCall, isDispHelper, ok bool) {
	t, hadMod := trimTemplateTagModifiers(body)
	if len(t) == 0 {
		return false, hadMod, false, false, false, hadMod
	}
	// Mustache/Handlebars comment {{! ... }} or delimiter change {{= ... =}}
	if t[0] == '!' || (t[0] == '=' && t[len(t)-1] == '=') {
		return true, false, false, false, false, !hasTemplateExploitToken(t)
	}
	if hasTemplateExploitToken(t) {
		return false, false, false, false, false, false
	}
	// Mustache/Handlebars section open {{#name}} / {{^name}} and close {{/name}}
	if t[0] == '#' || t[0] == '^' {
		if *depth >= len(stack) {
			return false, false, false, false, false, false
		}
		stack[*depth] = tmplBlockWith
		*depth++
		return true, false, true, false, false, true
	}
	if t[0] == '/' {
		if *depth == 0 || stack[*depth-1] != tmplBlockWith {
			return false, false, false, false, false, false
		}
		*depth--
		return true, false, true, false, false, true
	}
	// Go text/html template block actions: {{range ...}}, {{if ...}}, {{with ...}}, {{define ...}}, {{block ...}} -> {{end}}
	kEnd := 0
	for kEnd < len(t) && (isASCIIAlphaByte(t[kEnd]) || t[kEnd] == '.' || t[kEnd] == '_' || jsonDigit(t[kEnd])) {
		kEnd++
	}
	if kEnd > 0 && kEnd <= 20 {
		var kwBuf [20]byte
		for i := 0; i < kEnd; i++ {
			kwBuf[i] = asciiLowerLUT[t[i]]
		}
		kw := string(kwBuf[:kEnd])
		nextSpaceOrEOF := kEnd == len(t) || t[kEnd] == ' ' || t[kEnd] == '\t'
		if nextSpaceOrEOF {
			switch kw {
			case "range", "if", "with", "define", "block":
				if kEnd < len(t) {
					if *depth >= len(stack) {
						return false, false, false, false, false, false
					}
					stack[*depth] = tmplBlockBlock
					*depth++
					return true, false, true, false, false, true
				}
			case "end":
				if kEnd == len(t) && *depth > 0 && stack[*depth-1] == tmplBlockBlock {
					*depth--
					return true, false, true, false, false, true
				}
			case "else":
				if *depth > 0 && stack[*depth-1] == tmplBlockBlock {
					return true, false, true, false, false, true
				}
			case "i18n.tr", ".i18n.tr", "locale.tr", ".locale.tr", "ctx.locale.tr", "svg":
				if kEnd < len(t) {
					isDispHelper = true
				}
			}
		}
	}
	if checkPartialPaths && hasSlashAdjacentDotDot(t) {
		if !containsAnyFold(t, "include(") || !isSafeSingleRelativePartialArg(t, true) {
			return false, false, false, false, false, false
		}
	}
	var quote byte
	hasPipeOrComma := false
	hasParen := false
	for i := 0; i < len(t); i++ {
		ch := t[i]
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
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == '|' || ch == ',' {
			hasPipeOrComma = true
		} else if ch == '(' {
			hasParen = true
		}
		if isASCIIAlphaByte(ch) {
			hasIdent = true
		}
	}
	if quote != 0 {
		return false, false, false, false, false, false
	}
	isBareCall = hasParen && !hasPipeOrComma && t[len(t)-1] == ')'
	return hasIdent, false, false, isBareCall, isDispHelper, true
}

func lookupTemplateBlock(kw string) (openKind templateBlockKind, closeFor templateBlockKind) {
	switch kw {
	case "block":
		return tmplBlockBlock, tmplBlockNone
	case "endblock":
		return tmplBlockNone, tmplBlockBlock
	case "if":
		return tmplBlockIf, tmplBlockNone
	case "endif":
		return tmplBlockNone, tmplBlockIf
	case "for":
		return tmplBlockFor, tmplBlockNone
	case "endfor":
		return tmplBlockNone, tmplBlockFor
	case "macro":
		return tmplBlockMacro, tmplBlockNone
	case "endmacro":
		return tmplBlockNone, tmplBlockMacro
	case "filter":
		return tmplBlockFilter, tmplBlockNone
	case "endfilter":
		return tmplBlockNone, tmplBlockFilter
	case "apply":
		return tmplBlockApply, tmplBlockNone
	case "endapply":
		return tmplBlockNone, tmplBlockApply
	case "set":
		return tmplBlockSet, tmplBlockNone
	case "endset":
		return tmplBlockNone, tmplBlockSet
	case "capture":
		return tmplBlockCapture, tmplBlockNone
	case "endcapture":
		return tmplBlockNone, tmplBlockCapture
	case "tablerow":
		return tmplBlockTablerow, tmplBlockNone
	case "endtablerow":
		return tmplBlockNone, tmplBlockTablerow
	case "case":
		return tmplBlockCase, tmplBlockNone
	case "endcase":
		return tmplBlockNone, tmplBlockCase
	case "verbatim":
		return tmplBlockVerbatim, tmplBlockNone
	case "endverbatim":
		return tmplBlockNone, tmplBlockVerbatim
	case "raw":
		return tmplBlockRaw, tmplBlockNone
	case "endraw":
		return tmplBlockNone, tmplBlockRaw
	case "autoescape":
		return tmplBlockAutoescape, tmplBlockNone
	case "endautoescape":
		return tmplBlockNone, tmplBlockAutoescape
	case "spaceless":
		return tmplBlockSpaceless, tmplBlockNone
	case "endspaceless":
		return tmplBlockNone, tmplBlockSpaceless
	case "with":
		return tmplBlockWith, tmplBlockNone
	case "endwith":
		return tmplBlockNone, tmplBlockWith
	case "ifchanged":
		return tmplBlockIfchanged, tmplBlockNone
	case "endifchanged":
		return tmplBlockNone, tmplBlockIfchanged
	case "ifequal":
		return tmplBlockIfequal, tmplBlockNone
	case "endifequal":
		return tmplBlockNone, tmplBlockIfequal
	case "ifnotequal":
		return tmplBlockIfnotequal, tmplBlockNone
	case "endifnotequal":
		return tmplBlockNone, tmplBlockIfnotequal
	case "comment":
		return tmplBlockComment, tmplBlockNone
	case "endcomment":
		return tmplBlockNone, tmplBlockComment
	case "unless":
		return tmplBlockUnless, tmplBlockNone
	case "endunless":
		return tmplBlockNone, tmplBlockUnless
	case "embed":
		return tmplBlockEmbed, tmplBlockNone
	case "endembed":
		return tmplBlockNone, tmplBlockEmbed
	case "cache":
		return tmplBlockCache, tmplBlockNone
	case "endcache":
		return tmplBlockNone, tmplBlockCache
	case "trans":
		return tmplBlockTrans, tmplBlockNone
	case "endtrans":
		return tmplBlockNone, tmplBlockTrans
	case "blocktrans":
		return tmplBlockBlocktrans, tmplBlockNone
	case "endblocktrans":
		return tmplBlockNone, tmplBlockBlocktrans
	case "sandbox":
		return tmplBlockSandbox, tmplBlockNone
	case "endsandbox":
		return tmplBlockNone, tmplBlockSandbox
	}
	return tmplBlockNone, tmplBlockNone
}

func validateCurlyStmtTag(body []byte, stack *[24]templateBlockKind, depth *int, checkPartialPaths bool) bool {
	inVerbatim := *depth > 0 && (stack[*depth-1] == tmplBlockVerbatim || stack[*depth-1] == tmplBlockRaw || stack[*depth-1] == tmplBlockComment)
	t, _ := trimTemplateTagModifiers(body)
	if len(t) == 0 {
		return inVerbatim
	}
	// Smarty / custom curly-percent variable interpolation: {% $VAR %} or {% $VAR|FILTER:'...' %}
	if !inVerbatim && t[0] == '$' && len(t) >= 2 && (isASCIIAlphaByte(t[1]) || t[1] == '_') {
		if hasTemplateExploitToken(t) || (checkPartialPaths && hasSlashAdjacentDotDot(t)) {
			return false
		}
		var q byte
		for i := 0; i < len(t); i++ {
			if q != 0 {
				if t[i] == '\\' {
					i++
					continue
				}
				if t[i] == q {
					q = 0
				}
				continue
			}
			if t[i] == '\'' || t[i] == '"' {
				q = t[i]
			}
		}
		return q == 0
	}
	kEnd := 0
	for kEnd < len(t) && (isASCIIAlphaByte(t[kEnd]) || t[kEnd] == '_' || jsonDigit(t[kEnd])) {
		kEnd++
	}
	if kEnd < 2 || kEnd > 24 || !isASCIIAlphaByte(t[0]) {
		return inVerbatim
	}
	var kwBuf [24]byte
	for i := 0; i < kEnd; i++ {
		kwBuf[i] = asciiLowerLUT[t[i]]
	}
	kw := string(kwBuf[:kEnd])
	openKind, closeFor := lookupTemplateBlock(kw)

	if inVerbatim {
		if closeFor == stack[*depth-1] {
			*depth--
		} else if openKind == tmplBlockComment && stack[*depth-1] == tmplBlockComment && *depth < len(stack) {
			stack[*depth] = openKind
			*depth++
		}
		return true
	}

	if hasTemplateExploitToken(t) {
		return false
	}
	if checkPartialPaths && bytes.Contains(t, []byte("..")) {
		if bytes.Contains(t, []byte("../")) || bytes.Contains(t, []byte(`..\`)) {
			if (kw != "extends" && kw != "include" && kw != "import" && kw != "from" && kw != "use") ||
				!isSafeSingleRelativePartialArg(t, true) {
				return false
			}
		}
	}

	if closeFor != tmplBlockNone {
		if *depth == 0 || stack[*depth-1] != closeFor {
			return false
		}
		*depth--
		return true
	}

	rest := trimASCIISpaceBytes(t[kEnd:])
	if openKind == tmplBlockBlock {
		bNameEnd := 0
		for bNameEnd < len(rest) && (isASCIIAlphaByte(rest[bNameEnd]) || rest[bNameEnd] == '_' || jsonDigit(rest[bNameEnd])) {
			bNameEnd++
		}
		afterName := trimASCIISpaceBytes(rest[bNameEnd:])
		if len(afterName) >= 2 && (afterName[0] == '\'' || afterName[0] == '"') {
			return true
		}
	}
	if openKind == tmplBlockSet && bytes.IndexByte(rest, '=') >= 0 {
		return true
	}
	if openKind != tmplBlockNone {
		if *depth >= len(stack) {
			return false
		}
		stack[*depth] = openKind
		*depth++
		return true
	}

	switch kw {
	case "else", "elif", "elsif":
		if *depth == 0 {
			return false
		}
		top := stack[*depth-1]
		return top == tmplBlockIf || top == tmplBlockFor || top == tmplBlockCase || top == tmplBlockUnless || top == tmplBlockIfchanged
	case "when":
		return *depth > 0 && stack[*depth-1] == tmplBlockCase
	case "empty":
		return *depth > 0 && stack[*depth-1] == tmplBlockFor
	}
	return true
}

func validateEJSTagBody(body []byte, checkPartialPaths bool) bool {
	t := trimASCIISpaceBytes(body)
	if len(t) == 0 {
		return false
	}
	if t[0] == '#' {
		return true
	}
	if t[0] == '=' || t[0] == '-' || t[0] == '_' {
		t = trimASCIISpaceBytes(t[1:])
	}
	if len(t) > 0 && (t[len(t)-1] == '-' || t[len(t)-1] == '_') {
		t = trimASCIISpaceBytes(t[:len(t)-1])
	}
	if len(t) == 0 || hasTemplateExploitToken(t) {
		return false
	}
	if checkPartialPaths && hasSlashAdjacentDotDot(t) {
		if !containsAnyFold(t, "include(") || !isSafeSingleRelativePartialArg(t, true) {
			return false
		}
	}
	inComment := false
	var quote byte
	for i := 0; i < len(t); i++ {
		ch := t[i]
		if inComment {
			if ch == '\n' {
				inComment = false
			}
			continue
		}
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
		if ch == '/' && i+1 < len(t) && t[i+1] == '/' {
			inComment = true
			i++
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == '`' {
			return false
		}
	}
	if bytes.Contains(t, []byte("Function(")) ||
		containsAnyFold(t,
			"new function", "require(", "require ", "import(", "import ",
			"process.", "child_process", "mainmodule", "global.", "buffer.",
			"constructor", "prototype", "open4", "popen", "spawn",
			"exec", "system", "shell", "kernel", "io.", "file.", "dir.", "$(",
			"if true", "endif") {
		return false
	}
	return true
}
