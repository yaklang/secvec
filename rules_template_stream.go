package secvec

import ()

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
func hasUnicodePercentUStream(b []byte) bool {
	for i := 0; i+5 < len(b); i++ {
		if b[i] == '%' && (b[i+1] == 'u' || b[i+1] == 'U') &&
			isHexChar(b[i+2]) && isHexChar(b[i+3]) && isHexChar(b[i+4]) && isHexChar(b[i+5]) {
			return true
		}
	}
	return false
}

// Both extensions share the same separator. Walk the candidates once,
// even in dot-heavy paths. The template verifier also accepts a cue in
// the middle of a line; it need not be the last path component.
func hasPugExtensionStream(b []byte) bool {
	for i := 0; i <= len(b)-4; i++ {
		if b[i] == '.' && (streamHasPrefixFold(b[i+1:], "pug") || streamHasPrefixFold(b[i+1:], "jade")) {
			return true
		}
	}
	return false
}

func hasUnsafeJSONUnicodeEscapeStream(raw []byte) bool {
	for i := 0; i+5 < len(raw); i++ {
		if raw[i] != '\\' || (raw[i+1] != 'u' && raw[i+1] != 'U') {
			continue
		}
		if !isHexChar(raw[i+2]) || !isHexChar(raw[i+3]) || !isHexChar(raw[i+4]) || !isHexChar(raw[i+5]) {
			return true
		}
		hi := (decodeHexNibble(raw[i+2]) << 4) | decodeHexNibble(raw[i+3])
		lo := (decodeHexNibble(raw[i+4]) << 4) | decodeHexNibble(raw[i+5])
		if !isSafeJSONUnicodeCodepoint((uint16(hi) << 8) | uint16(lo)) {
			return true
		}
	}
	return false
}

func hasPercentHexEscapeStream(b []byte) bool {
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' && isHexChar(b[i+1]) && isHexChar(b[i+2]) {
			return true
		}
	}
	return false
}

func hasNonLiteralPercentHexEscapeStream(b []byte) bool {
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' && isHexChar(b[i+1]) && isHexChar(b[i+2]) {
			if ((i > 0 && b[i-1] == '<') || (i >= 2 && b[i-2] == '<' && b[i-1] == '/')) &&
				((streamHasPrefixFold(b[i:], "%def") && (i+4 >= len(b) || !isASCIIAlphaByte(b[i+4]))) ||
					(streamHasPrefixFold(b[i:], "%call") && (i+5 >= len(b) || !isASCIIAlphaByte(b[i+5])))) {
				continue
			}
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

func hasPercentEncodedAlnumStream(raw []byte) bool {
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

// hasSelectivePercentAlnumStream detects mixed keyword-obfuscation evasion where ASCII letters/digits
// are percent-encoded alongside raw unencoded syntax delimiters or spaces (e.g. "{% %69%66 'a'=='a' %}"),
// while permitting uniform RFC 3986 percent-encoding where all delimiters and spaces are also encoded.
func hasSelectivePercentAlnumStream(raw []byte) bool {
	if !hasPercentEncodedAlnumStream(raw) {
		return false
	}
	for _, c := range raw {
		switch c {
		case ' ', '{', '}', '<', '>', '\'', '"', '(', ')':
			return true
		}
	}
	return false
}

// hasDoublePercentEncodedDelimiterStream rejects double-URL-encoded template/SQL/markup delimiters
// (e.g. %257B, %257D, %253C, %253E, %2522, %2527) while preserving literal "%25" tags ("{%25 $VAR %25}").
func hasDoublePercentEncodedDelimiterStream(raw []byte) bool {
	for i := 0; i+4 < len(raw); i++ {
		if raw[i] == '%' && raw[i+1] == '2' && raw[i+2] == '5' && isHexChar(raw[i+3]) && isHexChar(raw[i+4]) {
			b := (decodeHexNibble(raw[i+3]) << 4) | decodeHexNibble(raw[i+4])
			if b != ' ' && b != '$' && b != '%' {
				return true
			}
		}
	}
	return false
}

func isTemplateStandaloneConstCondition(expr []byte) bool {
	s := trimASCIISpaceBytes(expr)
	if len(s) == 0 {
		return false
	}
	if (len(s) == 4 && streamHasPrefixFold(s, "true")) || (len(s) == 5 && streamHasPrefixFold(s, "false")) {
		return true
	}
	for _, c := range s {
		if !jsonDigit(c) {
			return false
		}
	}
	return true
}

func hasTemplateLiteralComparisonTautology(expr []byte) bool {
	s := trimASCIISpaceBytes(expr)
	for i := 0; i+1 < len(s); i++ {
		opLen := 0
		if (s[i] == '=' || s[i] == '!') && s[i+1] == '=' {
			opLen = 2
			if i+2 < len(s) && s[i+2] == '=' {
				opLen = 3
			}
		} else if s[i] == '<' && s[i+1] == '>' {
			opLen = 2
		}
		if opLen == 0 {
			continue
		}
		l := i - 1
		for l >= 0 && (s[l] == ' ' || s[l] == '\t') {
			l--
		}
		r := i + opLen
		for r < len(s) && (s[r] == ' ' || s[r] == '\t') {
			r++
		}
		if l >= 0 && r < len(s) {
			leftConst := s[l] == '\'' || s[l] == '"'
			if !leftConst && jsonDigit(s[l]) {
				k := l
				for k >= 0 && (jsonDigit(s[k]) || s[k] == '.') {
					k--
				}
				leftConst = k < 0 || !(isASCIIAlphaByte(s[k]) || s[k] == '_')
			}
			rightConst := s[r] == '\'' || s[r] == '"'
			if !rightConst && jsonDigit(s[r]) {
				k := r
				for k < len(s) && (jsonDigit(s[k]) || s[k] == '.') {
					k++
				}
				rightConst = k >= len(s) || !(isASCIIAlphaByte(s[k]) || s[k] == '_')
			}
			if leftConst && rightConst {
				return true
			}
		}
	}
	return false
}

func compileAnyFoldAC(lits ...string) *miniMaskAC {
	pats := make([]miniMaskACPat, len(lits))
	for i, s := range lits {
		pats[i] = miniMaskACPat{bit: 0, lit: s}
	}
	return newMiniMaskAC(pats)
}

var (
	tmplASTForbidAC = compileAnyFoldAC(
		"<#assign", "<#import", "<#global", "?new(", "?api",
		"{php}", "{$smarty", "<%@", "<%!",
		"${", "#{", "@{", "%x(", "<!entity",
	)
	tmplExploitTokenAC = compileAnyFoldAC(
		"_self.env", "_context", "_charset",
		"self.module", "self.template", "self.context", "self.attr",
		"request.application", "request.user", "config.items", "config.iteritems",
		"_memberaccess", "allowstaticmethodaccess",
		"getclass", "getdeclared", "class.forname", ".class.", "classloader", "forname",
		"runtime", "processbuilder", "subprocess", "os.popen", "os.system",
		".popen(", "passthru", "shell_exec", "call_user_func", "registerundefined",
		"|system", "|passthru", "|shell_exec", "|popen",
		"|map(", "|filter(", "|reduce(", "|sort(", "|attr(",
		"exec(", "system(", "eval(", "cycler", "lipsum", "joiner", "(lookup ",
	)
	tmplSafeRelPathForbidAC = compileAnyFoldAC(
		"/etc/", "/proc/", "/var/", "/root/", ".env", "passwd", "shadow", "win.ini", "web.config",
	)
	tmplExprForbidAC = compileAnyFoldAC(
		"new function", "require(", "require ", "import(", "import ",
		"process.", "child_process", "mainmodule", "global.", "buffer.",
		"constructor", "prototype", "open4", "popen", "spawn",
		"exec", "system", "shell", "kernel", "io.", "file.", "dir.", "$(",
		"if true", "endif",
	)
	tmplPugForbidAC = compileAnyFoldAC(
		"javascript:", "vbscript:", "data:", "http:", "https:", "eval(", "exec(", "require(", "process.", "__",
	)
	tmplMakoOpenAC   = compileAnyFoldAC("<%def ", "<%block ", "<%page ")
	tmplMakoForbidAC = compileAnyFoldAC(
		"import ", "__", "os.", "sys.", "subprocess", "popen", "system(", "eval(", "exec(",
		"open(", "getattr", "setattr", "globals", "builtins", "module", "runtime",
		"processbuilder", "jndi:", "<script", "javascript:", "vbscript:", "onerror", "onload", "onclick", "<!entity",
	)
	tmplLoopIdentForbidAC = compileAnyFoldAC(
		"self", "config", "request", "cycler", "lipsum", "joiner", "globals", "builtins", "class", "runtime",
	)
	tmplTutorialForbidAC = compileAnyFoldAC(
		"${", "#{", "@{", "%x(", "<!entity",
	)
)

func checkDeclarativeTemplateAST(view []byte, checkPartialPaths bool, hasHTMLEntities bool) bool {
	n := len(view)
	if n < 4 || n > 16384 {
		return false
	}
	if tmplASTForbidAC.matches(view) != 0 {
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

	hasDigitCanary := hasDigitOnlyOutsideText(view)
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
				if (topBlock == tmplBlockVerbatim || topBlock == tmplBlockRaw) &&
					streamIndexBytes(view[i+2:i+2+end], []byte("{%")) >= 0 {
					nextOpen := streamIndexBytes(view[i+2:i+2+end], []byte("{%"))
					i += 2 + nextOpen
					continue
				}
				body := view[i+2 : i+2+end]
				if hasTemplateExploitToken(body) {
					return false
				}
				if !validateCurlyStmtTag(body, &blockStack, &stackDepth, checkPartialPaths, !hasDigitCanary) {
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

		if view[i] == '-' && i+12 < n && streamHasPrefixBytes(view[i:], []byte("--TEMPLATE(")) {
			if stackDepth != 0 {
				return false
			}
		}

		if view[i] == '{' && i+1 < n && view[i+1] == '#' {
			inOutsideAlpha = false
			end := streamIndexBytes(view[i+2:], []byte("#}"))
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
			if !validateCurlyStmtTag(body, &blockStack, &stackDepth, checkPartialPaths, !hasDigitCanary) {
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
		if curlyTags == 0 && view[i] == '%' && i+1 < n && view[i+1] == '}' {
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
	if curlyTags > 0 && curlyExprs == 0 && ejsTags == 0 && outsideAlphaRuns == 0 {
		// Single standalone directive tag (`{% csrf_token %}`, `{% load x %}`, `{% extends "x" %}`)
		// or prose-free filter wrapper (`{% filter upper %}x{% endfilter %}`), excluding contextual `{% set var = ... %}` bindings.
		if (curlyTags == 1 && !streamContainsAnyFold(view, "set ")) || (curlyTags == 2 && outsideAlphaRuns == 0) {
			return false
		}
	}
	if curlyTags == 2 && curlyExprs == 1 && outsideAlphaRuns == 0 &&
		(streamContainsAnyFold(view, "endwith", "endfilter")) {
		return false
	}
	if !hasBlocks {
		if hasHTMLEntities || hasOutsideBackslash || hasDisplayHelper {
			return false
		}
		if bareCallExprs > 0 && curlyExprs == 1 && outsideAlphaRuns == 0 {
			return false
		}
	}
	multiLineExprSuite := curlyExprs >= 3 && streamIndexByte(view, '\n') >= 0
	if !hasBlocks && !hasIdentInExpr && !multiLineExprSuite &&
		!(emptyTrimExprs > 0 && outsideAlphaRuns >= 4) &&
		!(hasDotContext && outsideAlphaRuns >= 3) &&
		!(curlyComments > 0 && curlyExprs == 0 && outsideAlphaRuns >= 1 && n >= 12) {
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
	if !triple && len(b) > 0 && b[0] == '!' {
		if streamHasPrefixBytes(b, []byte("!--")) {
			if end := streamIndexBytes(b[3:], []byte("--}}")); end >= 0 {
				return 3 + end + 2
			}
			return -1
		}
		return streamIndexBytes(b, []byte("}}"))
	}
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

func hasTemplateCharCodeEscape(body []byte) bool {
	for i := 0; i+1 < len(body); i++ {
		if body[i] != '\\' {
			continue
		}
		esc := i + 1
		for esc < len(body) && esc-i < 4 && body[esc] == '\\' {
			esc++
		}
		if esc >= len(body) {
			return true
		}
		ch := body[esc]
		if ch >= '0' && ch <= '7' {
			return true
		}
		if (ch == 'x' || ch == 'X') && esc+2 < len(body) && isHexChar(body[esc+1]) && isHexChar(body[esc+2]) {
			return true
		}
		if (ch == 'u' || ch == 'U') && esc+4 < len(body) &&
			isHexChar(body[esc+1]) && isHexChar(body[esc+2]) && isHexChar(body[esc+3]) && isHexChar(body[esc+4]) {
			hi := (decodeHexNibble(body[esc+1]) << 4) | decodeHexNibble(body[esc+2])
			lo := (decodeHexNibble(body[esc+3]) << 4) | decodeHexNibble(body[esc+4])
			if !isSafeJSONUnicodeCodepoint((uint16(hi) << 8) | uint16(lo)) {
				return true
			}
		}
	}
	return false
}

func hasChainedBracketStringLookup(body []byte) bool {
	for i := 0; i+3 < len(body); i++ {
		if body[i] != ']' {
			continue
		}
		j := i + 1
		for j < len(body) && (body[j] == ' ' || body[j] == '\t') {
			j++
		}
		if j < len(body) && body[j] == '[' {
			j++
			for j < len(body) && (body[j] == ' ' || body[j] == '\t') {
				j++
			}
			if j < len(body) && (body[j] == '\'' || body[j] == '"') {
				return true
			}
		}
	}
	return false
}

func hasTemplateExploitToken(body []byte) bool {
	if streamContainsBytes(body, []byte("__")) || hasTemplateCharCodeEscape(body) || hasChainedBracketStringLookup(body) {
		return true
	}
	if tmplExploitTokenAC.matches(body) != 0 {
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
	if !streamContainsBytes(body, []byte("..")) {
		return true
	}
	if !allowIncludeCall {
		return false
	}
	if streamCountBytes(body, []byte("..")) > 1 || streamContainsBytes(body, []byte(`\`)) ||
		tmplSafeRelPathForbidAC.matches(body) != 0 {
		return false
	}
	idx := streamIndexBytes(body, []byte(".."))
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
		return false, false, false, false, false, !hasTemplateExploitToken(t)
	}
	if hasTemplateExploitToken(t) || eqFoldASCII(t, "session") || eqFoldASCII(t, "log") || streamHasPrefixFold(t, "log ") {
		return false, false, false, false, false, false
	}
	// Mustache/Handlebars section open {{#name}} / {{^name}} and close {{/name}}
	if t[0] == '#' || t[0] == '^' {
		sec := trimASCIISpaceBytes(t[1:])
		if eqFoldASCII(sec, "if true") || eqFoldASCII(sec, "if false") || eqFoldASCII(sec, "each this") {
			return false, false, false, false, false, false
		}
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
			case "break", "continue":
				if kEnd == len(t) && *depth > 0 && stack[*depth-1] == tmplBlockBlock {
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
		if !streamContainsAnyFold(t, "include(") || !isSafeSingleRelativePartialArg(t, true) {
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
	isBareCall = hasParen && !hasPipeOrComma && t[len(t)-1] == ')' && (t[0] != '(' || streamIndexByte(t[1:], '(') >= 0)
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

func hasDigitOnlyOutsideText(view []byte) bool {
	inTag := false
	hasDigit := false
	hasAlpha := false
	for i := 0; i < len(view); i++ {
		if !inTag && i+1 < len(view) && view[i] == '{' && (view[i+1] == '%' || view[i+1] == '{' || view[i+1] == '#') {
			inTag = true
			i++
			continue
		}
		if inTag && i+1 < len(view) && (view[i] == '%' || view[i] == '}' || view[i] == '#') && view[i+1] == '}' {
			inTag = false
			i++
			continue
		}
		if !inTag {
			if jsonDigit(view[i]) {
				hasDigit = true
			} else if isASCIIAlphaByte(view[i]) {
				hasAlpha = true
			}
		}
	}
	return hasDigit && !hasAlpha
}

func validateCurlyStmtTag(body []byte, stack *[24]templateBlockKind, depth *int, checkPartialPaths bool, allowMultiLineBoolIf bool) bool {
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
	if checkPartialPaths && streamContainsBytes(t, []byte("..")) {
		if streamContainsBytes(t, []byte("../")) || streamContainsBytes(t, []byte(`..\`)) {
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
	if ((openKind == tmplBlockIf || openKind == tmplBlockUnless || kw == "elif" || kw == "elsif") &&
		hasTemplateLiteralComparisonTautology(rest)) ||
		(!allowMultiLineBoolIf && (openKind == tmplBlockIf || openKind == tmplBlockUnless) && isTemplateStandaloneConstCondition(rest)) {
		return false
	}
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
	if openKind == tmplBlockSet && streamIndexByte(rest, '=') >= 0 {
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
		if !streamContainsAnyFold(t, "include(") || !isSafeSingleRelativePartialArg(t, true) {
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
	if streamContainsBytes(t, []byte("Function(")) ||
		tmplExprForbidAC.matches(t) != 0 {
		return false
	}
	return true
}

func isSafePugRelTemplatePath(p []byte) bool {
	if len(p) < 5 || len(p) > 256 || p[0] == '/' || p[0] == '\\' {
		return false
	}
	if !(streamHasSuffixFold(p, ".pug") || streamHasSuffixFold(p, ".jade")) {
		return false
	}
	if streamCountBytes(p, []byte("..")) > 2 ||
		tmplSafeRelPathForbidAC.matches(p) != 0 {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if !(isASCIIAlphaByte(c) || jsonDigit(c) || c == '_' || c == '-' || c == '.' || c == '/') {
			return false
		}
		if c == '.' && i+1 < len(p) && p[i+1] == '.' {
			if (i > 0 && p[i-1] != '/') || i+2 >= len(p) || p[i+2] != '/' {
				return false
			}
		}
	}
	return true
}

func isSimplePugIdent(b []byte) bool {
	if len(b) == 0 || len(b) > 64 || !(isASCIIAlphaByte(b[0]) || b[0] == '_') {
		return false
	}
	for i := 1; i < len(b); i++ {
		c := b[i]
		if !(isASCIIAlphaByte(c) || jsonDigit(c) || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isSafePugRelativeScriptAttr(attr []byte) bool {
	t := trimASCIISpaceBytes(attr)
	if !streamHasPrefixFold(t, "src=") || len(t) < 9 {
		return false
	}
	val := trimASCIISpaceBytes(t[4:])
	if len(val) < 5 || (val[0] != '\'' && val[0] != '"') || val[len(val)-1] != val[0] {
		return false
	}
	inner := val[1 : len(val)-1]
	if len(inner) < 4 || inner[0] == '/' || !streamHasSuffixFold(inner, ".js") || streamContainsBytes(inner, []byte("..")) {
		return false
	}
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if !(isASCIIAlphaByte(c) || jsonDigit(c) || c == '_' || c == '-' || c == '.' || c == '/') {
			return false
		}
	}
	return true
}

func checkDeclarativePugTemplate(view []byte) bool {
	b := trimASCIISpaceBytes(view)
	if len(b) < 12 || len(b) > 4096 || !hasPugExtensionStream(b) {
		return false
	}
	if streamIndexByte(b, '<') >= 0 || streamIndexByte(b, '>') >= 0 ||
		streamIndexByte(b, '`') >= 0 || streamIndexByte(b, ';') >= 0 || streamIndexByte(b, '\\') >= 0 ||
		streamContainsBytes(b, []byte("!{")) || streamContainsBytes(b, []byte("//")) ||
		tmplPugForbidAC.matches(b) != 0 {
		return false
	}
	hasDirective := false
	start := 0
	lineIdx := 0
	for start <= len(b) {
		end := streamIndexByte(b[start:], '\n')
		var line []byte
		if end < 0 {
			line = b[start:]
			start = len(b) + 1
		} else {
			line = b[start : start+end]
			start += end + 1
		}
		t := trimASCIISpaceBytes(line)
		if len(t) == 0 {
			continue
		}
		if streamHasPrefixFold(t, "extends ") || streamHasPrefixFold(t, "extend ") || streamHasPrefixFold(t, "include ") {
			sp := streamIndexByte(t, ' ')
			if sp < 0 || !isSafePugRelTemplatePath(trimASCIISpaceBytes(t[sp+1:])) {
				return false
			}
			hasDirective = true
			lineIdx++
			continue
		}
		if lineIdx == 0 {
			return false
		}
		if streamHasPrefixFold(t, "block prepend ") || streamHasPrefixFold(t, "block append ") {
			if !isSimplePugIdent(trimASCIISpaceBytes(t[14:])) {
				return false
			}
			lineIdx++
			continue
		}
		if streamHasPrefixFold(t, "block ") || streamHasPrefixFold(t, "prepend ") || streamHasPrefixFold(t, "append ") {
			sp := streamIndexByte(t, ' ')
			if sp < 0 || !isSimplePugIdent(trimASCIISpaceBytes(t[sp+1:])) {
				return false
			}
			lineIdx++
			continue
		}
		// Indented static tag declaration, e.g. script(src='foo.js')
		if line[0] != ' ' && line[0] != '\t' {
			return false
		}
		pOpen := streamIndexByte(t, '(')
		if pOpen <= 0 || t[len(t)-1] != ')' {
			return false
		}
		tagName := t[:pOpen]
		if !isSimplePugIdent(tagName) {
			return false
		}
		attrBody := t[pOpen+1 : len(t)-1]
		if streamHasPrefixFold(tagName, "script") && len(tagName) == 6 {
			if !isSafePugRelativeScriptAttr(attrBody) {
				return false
			}
		} else if streamContainsBytes(attrBody, []byte("#{")) || streamContainsAnyFold(attrBody, "on", "srcdoc", "href=") {
			return false
		}
		lineIdx++
	}
	return hasDirective
}

func checkDeclarativeMakoTemplate(view []byte, checkPartialPaths bool) bool {
	n := len(view)
	if n < 16 || n > 8192 || (tmplMakoOpenAC.matches(view) == 0 || !streamContainsBytes(view, []byte("${"))) {
		return false
	}
	if (checkPartialPaths && hasSlashAdjacentDotDot(view)) ||
		tmplMakoForbidAC.matches(view) != 0 {
		return false
	}
	makoBlocks := 0
	openDefs := 0
	openBlocks := 0
	openCalls := 0
	exprCount := 0
	i := 0
	for i < n {
		if view[i] == '<' && i+2 < n && view[i+1] == '/' && view[i+2] == '%' {
			if streamHasPrefixFold(view[i:], "</%def>") {
				if openDefs <= 0 {
					return false
				}
				openDefs--
				i += len("</%def>")
				continue
			}
			if streamHasPrefixFold(view[i:], "</%block>") {
				if openBlocks <= 0 {
					return false
				}
				openBlocks--
				i += len("</%block>")
				continue
			}
			if streamHasPrefixFold(view[i:], "</%call>") {
				if openCalls <= 0 {
					return false
				}
				openCalls--
				i += len("</%call>")
				continue
			}
			return false
		}
		if view[i] == '<' && i+1 < n && view[i+1] == '%' {
			if streamHasPrefixFold(view[i:], "<%def ") || streamHasPrefixFold(view[i:], "<%block ") ||
				streamHasPrefixFold(view[i:], "<%page ") || streamHasPrefixFold(view[i:], "<%namespace ") ||
				streamHasPrefixFold(view[i:], "<%self:") || streamHasPrefixFold(view[i:], "<%call ") {
				isDef := streamHasPrefixFold(view[i:], "<%def ")
				isBlk := streamHasPrefixFold(view[i:], "<%block ")
				isCall := streamHasPrefixFold(view[i:], "<%call ")
				j := i + 2
				var q byte
				for j < n {
					if q != 0 {
						if view[j] == '\\' {
							j += 2
							continue
						}
						if view[j] == q {
							q = 0
						}
						j++
						continue
					}
					if view[j] == '"' || view[j] == '\'' {
						q = view[j]
						j++
						continue
					}
					if view[j] == '>' {
						break
					}
					j++
				}
				if j >= n || q != 0 {
					return false
				}
				selfClose := view[j-1] == '/'
				if !selfClose {
					if isDef {
						openDefs++
					} else if isBlk {
						openBlocks++
					} else if isCall {
						openCalls++
					} else {
						return false
					}
				}
				makoBlocks++
				i = j + 1
				continue
			}
			// Python code block <% ... %>: only permit simple constant assignments without calls or semicolons.
			end := findTemplateTagClose(view[i+2:], '%', '>')
			if end < 0 {
				return false
			}
			code := trimASCIISpaceBytes(view[i+2 : i+2+end])
			if streamIndexByte(code, '(') >= 0 || streamIndexByte(code, ';') >= 0 ||
				streamIndexByte(code, '`') >= 0 || hasTemplateExploitToken(code) {
				return false
			}
			i += 2 + end + 2
			continue
		}
		if view[i] == '$' && i+1 < n && view[i+1] == '{' {
			j := i + 2
			depth := 1
			var q byte
			for j < n && depth > 0 {
				if q != 0 {
					if view[j] == '\\' {
						j += 2
						continue
					}
					if view[j] == q {
						q = 0
					}
					j++
					continue
				}
				if view[j] == '"' || view[j] == '\'' {
					q = view[j]
					j++
					continue
				}
				if view[j] == '{' {
					depth++
				} else if view[j] == '}' {
					depth--
					if depth == 0 {
						break
					}
				}
				j++
			}
			if depth != 0 || q != 0 {
				return false
			}
			body := trimASCIISpaceBytes(view[i+2 : j])
			if len(body) == 0 || hasTemplateExploitToken(body) || streamContainsBytes(body, []byte("${")) {
				return false
			}
			exprCount++
			i = j + 1
			continue
		}
		i++
	}
	if makoBlocks == 0 || exprCount == 0 || openDefs != 0 || openBlocks != 0 || openCalls != 0 {
		return false
	}
	// Check line-level Mako control blocks (% for / % endfor, % if / % endif).
	lineDepth := 0
	start := 0
	for start <= n {
		end := streamIndexByte(view[start:], '\n')
		var line []byte
		if end < 0 {
			line = view[start:]
			start = n + 1
		} else {
			line = view[start : start+end]
			start += end + 1
		}
		t := trimASCIISpaceBytes(line)
		if len(t) > 1 && t[0] == '%' && t[1] != '>' {
			rest := trimASCIISpaceBytes(t[1:])
			if streamHasPrefixFold(rest, "for ") || streamHasPrefixFold(rest, "if ") {
				lineDepth++
			} else if streamHasPrefixFold(rest, "endfor") || streamHasPrefixFold(rest, "endif") {
				if lineDepth <= 0 {
					return false
				}
				lineDepth--
			}
		}
	}
	return lineDepth == 0
}

func checkMultiExprTemplateMathSheet(view []byte) bool {
	n := len(view)
	if n < 64 || n > 4096 || streamCountBytes(view, []byte("\n")) < 4 {
		return false
	}
	exprTags := 0
	outsideAlpha := 0
	hasFloat := false
	i := 0
	for i < n {
		if view[i] == '{' && i+1 < n && view[i+1] == '{' {
			if i+2 < n && view[i+2] == '{' {
				return false
			}
			end := streamIndexBytes(view[i+2:], []byte("}}"))
			if end <= 0 {
				return false
			}
			body := trimASCIISpaceBytes(view[i+2 : i+2+end])
			if len(body) == 0 {
				return false
			}
			for j := 0; j < len(body); {
				c := body[j]
				switch {
				case jsonDigit(c):
					if j+2 < len(body) && body[j+1] == '.' && jsonDigit(body[j+2]) {
						hasFloat = true
					}
					j++
				case c == '.' || c == '+' || c == '-' || c == '*' || c == '/' || c == '^' ||
					c == '(' || c == ')' || c == '!' || c == '|' || c == '&' || c == '=' ||
					c == ' ' || c == '\t':
					j++
				case isASCIIAlphaByte(c):
					k := j
					for k < len(body) && isASCIIAlphaByte(body[k]) {
						k++
					}
					w := body[j:k]
					if !eqFoldASCII(w, "true") && !eqFoldASCII(w, "false") {
						return false
					}
					j = k
				default:
					return false
				}
			}
			exprTags++
			i += 2 + end + 2
			continue
		}
		ch := view[i]
		if isASCIIAlphaByte(ch) {
			outsideAlpha++
			i++
			continue
		}
		if jsonDigit(ch) || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			i++
			continue
		}
		return false
	}
	return exprTags >= 5 && outsideAlpha >= 5 && hasFloat
}

func isSafeLoopIdentToken(b []byte, allowDots bool) bool {
	if len(b) == 0 || len(b) > 64 || (!isASCIIAlphaByte(b[0]) && b[0] != '_') || streamContainsBytes(b, []byte("__")) {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if isASCIIAlphaByte(c) || jsonDigit(c) || c == '_' {
			continue
		}
		if allowDots && c == '.' && i > 0 && i+1 < len(b) && b[i-1] != '.' {
			continue
		}
		return false
	}
	return tmplLoopIdentForbidAC.matches(b) == 0
}

func checkPureLoopControlHeaderOrFooter(view []byte) bool {
	t := trimASCIISpaceBytes(view)
	if len(t) < 10 || len(t) > 256 || !streamHasPrefixBytes(t, []byte("{%")) || !streamHasSuffixBytes(t, []byte("%}")) {
		return false
	}
	tags := 0
	i := 0
	for i < len(t) {
		for i < len(t) && (t[i] == ' ' || t[i] == '\t' || t[i] == '\r' || t[i] == '\n') {
			i++
		}
		if i >= len(t) {
			break
		}
		if i+3 >= len(t) || t[i] != '{' || t[i+1] != '%' {
			return false
		}
		end := streamIndexBytes(t[i+2:], []byte("%}"))
		if end <= 0 {
			return false
		}
		body, _ := trimTemplateTagModifiers(t[i+2 : i+2+end])
		if eqFoldASCII(body, "endfor") {
			tags++
			i += 2 + end + 2
			continue
		}
		if !streamHasPrefixFold(body, "for ") {
			return false
		}
		rest := trimASCIISpaceBytes(body[4:])
		sp := streamIndexAny(rest, " \t")
		if sp <= 0 {
			return false
		}
		iterVar := rest[:sp]
		afterVar := trimASCIISpaceBytes(rest[sp:])
		if !streamHasPrefixFold(afterVar, "in ") {
			return false
		}
		coll := trimASCIISpaceBytes(afterVar[3:])
		if !isSafeLoopIdentToken(iterVar, false) || !isSafeLoopIdentToken(coll, true) {
			return false
		}
		tags++
		i += 2 + end + 2
	}
	return tags >= 1 && tags <= 4
}

func checkMultiBlockTemplateTutorialExcerpt(view []byte, checkPartialPaths bool) bool {
	n := len(view)
	if n < 180 || n > 4096 || streamCountBytes(view, []byte("\n")) < 5 ||
		streamIndexAny(view, "<>") >= 0 || hasDigitOnlyOutsideText(view) ||
		tmplTutorialForbidAC.matches(view) != 0 {
		return false
	}
	var stack [24]templateBlockKind
	depth := 0
	totalTags := 0
	closedOrCycles := 0
	boundaryMismatches := 0
	outsideAlphaRuns := 0
	inOutsideAlpha := false
	i := 0
	for i < n {
		if depth > 0 && stack[depth-1] == tmplBlockComment {
			endIdx := streamIndexBytes(view[i:], []byte("{%"))
			if endIdx < 0 {
				return false
			}
			i += endIdx
			closeOff := findTemplateTagClose(view[i+2:], '%', '}')
			if closeOff < 0 {
				return false
			}
			body, _ := trimTemplateTagModifiers(view[i+2 : i+2+closeOff])
			if eqFoldASCII(body, "endcomment") {
				depth--
				closedOrCycles++
				totalTags++
			}
			i += 2 + closeOff + 2
			continue
		}
		if view[i] == '{' && i+1 < n && view[i+1] == '#' {
			inOutsideAlpha = false
			end := streamIndexBytes(view[i+2:], []byte("#}"))
			if end < 0 || hasTemplateExploitToken(view[i+2:i+2+end]) {
				return false
			}
			totalTags++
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
			t, _ := trimTemplateTagModifiers(body)
			if len(t) == 0 || hasTemplateExploitToken(t) {
				return false
			}
			kEnd := 0
			for kEnd < len(t) && (isASCIIAlphaByte(t[kEnd]) || t[kEnd] == '_' || jsonDigit(t[kEnd])) {
				kEnd++
			}
			if kEnd < 2 || kEnd > 24 || !isASCIIAlphaByte(t[0]) {
				return false
			}
			var kwBuf [24]byte
			for k := 0; k < kEnd; k++ {
				kwBuf[k] = asciiLowerLUT[t[k]]
			}
			kw := string(kwBuf[:kEnd])
			if checkPartialPaths && streamContainsBytes(t, []byte("..")) {
				if (kw != "extends" && kw != "include" && kw != "import" && kw != "from" && kw != "use") ||
					!isSafeSingleRelativePartialArg(t, true) {
					return false
				}
			}
			openKind, closeFor := lookupTemplateBlock(kw)
			rest := trimASCIISpaceBytes(t[kEnd:])
			if (openKind == tmplBlockIf || openKind == tmplBlockUnless || kw == "elif" || kw == "elsif") &&
				hasTemplateLiteralComparisonTautology(rest) {
				return false
			}
			switch {
			case closeFor != tmplBlockNone:
				if depth > 0 && stack[depth-1] == closeFor {
					depth--
					closedOrCycles++
				} else {
					boundaryMismatches++
				}
			case openKind == tmplBlockSet && streamIndexByte(rest, '=') >= 0:
			case openKind != tmplBlockNone:
				if depth >= len(stack) {
					return false
				}
				stack[depth] = openKind
				depth++
			case kw == "elif" || kw == "elsif" || kw == "else":
				if depth == 0 {
					boundaryMismatches++
					stack[0] = tmplBlockIf
					depth = 1
				} else if stack[depth-1] != tmplBlockIf && stack[depth-1] != tmplBlockFor &&
					stack[depth-1] != tmplBlockCase && stack[depth-1] != tmplBlockUnless {
					return false
				}
			case kw == "cycle":
				closedOrCycles++
			case kw == "include" || kw == "extends" || kw == "now" || kw == "widthratio" || kw == "firstof" || kw == "load":
			default:
				return false
			}
			totalTags++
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
			var tmpStack [24]templateBlockKind
			tmpDepth := 0
			_, _, isBlk, _, _, ok := validateCurlyExprTag(view[i+openLen:i+openLen+end], &tmpStack, &tmpDepth, checkPartialPaths)
			if !ok || isBlk {
				return false
			}
			totalTags++
			i += openLen + end + openLen
			continue
		}
		if i+1 < n && ((view[i] == '%' && (view[i+1] == '}' || view[i+1] == '>')) ||
			(view[i] == '}' && view[i+1] == '}') || (view[i] == '#' && view[i+1] == '}')) {
			return false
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
	return totalTags >= 4 && outsideAlphaRuns >= 6 && closedOrCycles >= 2 && boundaryMismatches+depth <= 2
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

const (
	tmplBitValidNoPaths int32 = 1 << iota
	tmplBitValidPaths
	tmplBitValidMath
	tmplBitJSONValidNoPaths
	tmplBitJSONValidPaths
	tmplBitJSONValidMath
	tmplBitMakoFormNoPaths
	tmplBitMakoFormPaths
	tmplBitMakoURINoPaths
	tmplBitMakoURIPaths
	tmplBitHasPugExt
	tmplBitHasNonLitPctHex
	tmplBitHasDoublePctDelim
	tmplBitHasPctU
	tmplBitHasSelPctAlnum
	tmplBitHasUnsafeJSONUni
	tmplBitEncodedMakoDef
)

func hasTemplateCueBytes(b []byte, mask *[4]uint64) bool {
	if maskHas(mask, '{') {
		for i := 0; i+1 < len(b); i++ {
			if b[i] == '{' && (b[i+1] == '{' || b[i+1] == '%' || b[i+1] == '#') {
				return true
			}
			if (b[i] == '$' || b[i] == '#' || b[i] == '@') && b[i+1] == '{' {
				return true
			}
		}
	}
	if maskHas(mask, '<') && maskHas(mask, '%') {
		for i := 0; i+1 < len(b); i++ {
			if b[i] == '<' && b[i+1] == '%' {
				return true
			}
		}
	}
	if maskHas(mask, '%') && (streamContainsBytes(b, []byte("%3c%25")) || streamContainsBytes(b, []byte("%3C%25"))) {
		return true
	}
	if maskHas(mask, '.') && hasPugExtensionStream(b) {
		return true
	}
	if maskHas(mask, '\n') && (streamHasPrefixFold(b, "doctype") || streamHasPrefixFold(b, "extends ") || streamHasPrefixFold(b, "block ") || streamHasPrefixFold(b, "mixin ") || streamHasPrefixFold(b, "include ")) {
		return true
	}
	return false
}

func evalTemplateViewBits(view []byte, hasFences, hasHTMLEnt, needMath bool, scratch []byte) (noPaths, withPaths, mathOK bool) {
	if streamContainsBytes(view, []byte("%25")) {
		if hasNonLiteralPercentHexEscapeStream(view) {
			return false, false, false
		}
		if cap(scratch) >= len(view) {
			view = collapseLiteralPercent25(view, scratch[:0])
		}
	}
	if needMath && !hasFences && !hasHTMLEnt {
		mathOK = checkMultiExprTemplateMathSheet(view)
	}
	evalMode := func(checkPaths bool) bool {
		if checkDeclarativeTemplateAST(view, checkPaths, hasHTMLEnt) {
			return true
		}
		return !hasFences && !hasHTMLEnt &&
			(checkDeclarativePugTemplate(view) ||
				checkDeclarativeMakoTemplate(view, checkPaths) ||
				mathOK ||
				checkPureLoopControlHeaderOrFooter(view) ||
				checkMultiBlockTemplateTutorialExcerpt(view, checkPaths))
	}
	noPaths = evalMode(false)
	if streamContainsBytes(view, []byte("..")) {
		withPaths = evalMode(true)
	} else {
		withPaths = noPaths
	}
	return
}

func evalTemplateStreamBits(b []byte, mask *[4]uint64, hasFences, hasHTMLEnt, needMath bool, scratch []byte) int32 {
	if len(b) < 4 || len(b) > 16384 {
		return 0
	}
	var bits int32
	if maskHas(mask, '.') && hasPugExtensionStream(b) {
		bits |= tmplBitHasPugExt
	}
	nonLitPct := false
	if maskHas(mask, '%') {
		nonLitPct = hasNonLiteralPercentHexEscapeStream(b)
		if nonLitPct {
			bits |= tmplBitHasNonLitPctHex
		}
		if hasDoublePercentEncodedDelimiterStream(b) {
			bits |= tmplBitHasDoublePctDelim
		}
		if hasUnicodePercentUStream(b) {
			bits |= tmplBitHasPctU
		}
		if hasSelectivePercentAlnumStream(b) {
			bits |= tmplBitHasSelPctAlnum
		}
		if streamContainsAnyFold(b, "%3c%25def", "%3c%25call") {
			bits |= tmplBitEncodedMakoDef
		}
	}
	if maskHas(mask, '\\') && hasUnsafeJSONUnicodeEscapeStream(b) {
		bits |= tmplBitHasUnsafeJSONUni
	}
	noP, withP, mathOK := evalTemplateViewBits(b, hasFences, hasHTMLEnt, needMath, scratch)
	if noP {
		bits |= tmplBitValidNoPaths
	}
	if withP {
		bits |= tmplBitValidPaths
	}
	if mathOK {
		bits |= tmplBitValidMath
	}
	if !nonLitPct && maskHas(mask, '\\') && cap(scratch) >= len(b) {
		if unesc, ok := decodeJSONFieldStream(b, scratch[:0], true); ok && !hasNonLiteralPercentHexEscapeStream(unesc) {
			jNoP, jWithP, jMath := evalTemplateViewBits(unesc, hasFences, hasHTMLEnt, needMath, nil)
			if jNoP {
				bits |= tmplBitJSONValidNoPaths
			}
			if jWithP {
				bits |= tmplBitJSONValidPaths
			}
			if jMath {
				bits |= tmplBitJSONValidMath
			}
		}
	}
	if bits&tmplBitEncodedMakoDef != 0 && cap(scratch) >= len(b) {
		if decF, ok := singlePercentDecodeUTF8(b, true, scratch[:0]); ok && !hasNonLiteralPercentHexEscapeStream(decF) {
			mNoP, mWithP, _ := evalTemplateViewBits(decF, hasFences, hasHTMLEnt, false, nil)
			if mNoP {
				bits |= tmplBitMakoFormNoPaths
			}
			if mWithP {
				bits |= tmplBitMakoFormPaths
			}
		}
		if decU, ok := singlePercentDecodeUTF8(b, false, scratch[:0]); ok && !hasNonLiteralPercentHexEscapeStream(decU) {
			mNoP, mWithP, _ := evalTemplateViewBits(decU, hasFences, hasHTMLEnt, false, nil)
			if mNoP {
				bits |= tmplBitMakoURINoPaths
			}
			if mWithP {
				bits |= tmplBitMakoURIPaths
			}
		}
	}
	return bits
}
