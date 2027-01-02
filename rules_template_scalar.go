package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

const (
	tmBitShellPipe uint64 = 1 << iota
	tmBitShellReader
	tmBitShellTransfer
	tmBitDoubleBraceRoot
	tmBitStmtSolo
	tmBitStmtConvSolo
	tmBitStmtTagArg
	tmBitStmtStringVerb
	tmBitPageCtxExcl
	tmBitDotProp2
	tmBitAnyIdentMem
	tmBitConfigRoot
	tmBitConfigNoArg
	tmBitSensitiveKey
	tmBitSpawnRecv
	tmBitSpawnFn
	tmBitSubprocFn
	tmBitBareLauncher
	tmBitOsMethod
	tmBitExecMethod
	tmBitReflectLangCls
	tmBitDotCall
	tmBitReqProp3
	tmBitPageCtxProp
)

type secVecTmplRules struct {
	frame     *ragel.TemplateFramePlan
	words     *ragel.ASCIIClassifier
	unitLex   *ragel.ASCIIClassifier
	shellCls  *ragel.ASCIIClassifier
	shellMask uint64
	winCls    *ragel.ASCIIClassifier
	winMask   uint64
}

var secVecTemplateRules = compileSecVecTemplateRules()

func compileSecVecTemplateRules() *secVecTmplRules {
	unitLex, _ := fieldplan.UnitClassifiers()
	shellCls, shellMask := fieldplan.ProgramClassifierForRole("shell")
	winCls, winMask := fieldplan.ProgramClassifierForRole("windows")

	exprs := []string{
		"(?i:sh|bash|dash|ash|zsh|ksh|/bin/sh|/bin/bash)",      // tmBitShellPipe
		"(?i:cat|head|tail|nl|more|less)",                      // tmBitShellReader
		"(?i:curl|wget)",                                       // tmBitShellTransfer
		"(?i:config|settings|request|self|session)",            // tmBitDoubleBraceRoot
		"(?i:debug|csrf_token)",                                // tmBitStmtSolo
		"(?i:config|settings|self)",                            // tmBitStmtConvSolo
		"(?i:openblock|openvariable|closeblock|closevariable)", // tmBitStmtTagArg
		"(?i:now|extends)",                                     // tmBitStmtStringVerb
		"(?i:contextPath|locale|requestURI|scheme|serverName)", // tmBitPageCtxExcl
		"(?i:data_model|globals|main)",                         // tmBitDotProp2
		"(?i:__class__|__globals__|__builtins__)",              // tmBitAnyIdentMem
		"(?i:config|settings)",                                 // tmBitConfigRoot
		"(?i:items|keys|values)",                               // tmBitConfigNoArg
		"(?i:secret|password|credentials|token)",               // tmBitSensitiveKey
		"(?i:child_process|process)",                           // tmBitSpawnRecv
		"(?i:spawn|spawnSync|execFile|execFileSync)",           // tmBitSpawnFn
		"(?i:run|call|check_call|check_output|Popen)",          // tmBitSubprocFn
		"(?i:exec|system|popen)",                               // tmBitBareLauncher
		"(?i:system|popen|execute)",                            // tmBitOsMethod
		"(?i:exec|execSync)",                                   // tmBitExecMethod
		"(?i:ProcessBuilder|Runtime|String)",                   // tmBitReflectLangCls
		"(?i:getRealPath|getSession|getServletContext)",        // tmBitDotCall
		"(?i:environ|application|args|cookies|user)",           // tmBitReqProp3
		"(?i:servletContext|session)",                          // tmBitPageCtxProp
	}

	words, err := ragel.CompileASCIIClassifier(exprs, 1024)
	if err != nil {
		panic("secvec: compile template classifier: " + err.Error())
	}

	return &secVecTmplRules{
		frame: ragel.CompileTemplateFramePlan(ragel.TemplateFrameSpec{
			MaxBytes: maxNumericView,
			FoldPlan: scalarFoldPlan,
		}),
		words:     words,
		unitLex:   unitLex,
		shellCls:  shellCls,
		shellMask: shellMask,
		winCls:    winCls,
		winMask:   winMask,
	}
}

func templateProduct(b []byte, min int) bool {
	b = trimScalar(b)
	if len(b) >= 5 && b[0] == '(' && b[len(b)-1] == ')' {
		b = trimScalar(b[1 : len(b)-1])
	} else if len(b) >= 6 && (b[0] == '$' || b[0] == '#') && b[1] == '{' && b[len(b)-1] == '}' {
		b = trimScalar(b[2 : len(b)-1])
	} else if len(b) >= 9 && tmHasPrefixFold(b, "print") && b[5] == '(' && b[len(b)-1] == ')' {
		b = trimScalar(b[6 : len(b)-1])
	}
	left, right, found := tmTakeOperand(b, '*')
	return found && (productOperand(left, min, false) && productOperand(right, min, min == 1) ||
		min == 1 && productOperand(left, min, true) && productOperand(right, min, false))
}

func productOperand(b []byte, min int, quoted bool) bool {
	b = trimScalar(b)
	if quoted && len(b) >= 3 && (b[0] == '\'' || b[0] == '"') && b[len(b)-1] == b[0] {
		b = b[1 : len(b)-1]
	}
	return len(b) >= min && len(b) <= 10 && fieldplan.TokenUnit(b).HasAny(fieldplan.UnitDecimal)
}

func templateScalarCandidate(ctx *ragel.ActionCtx) bool {
	tr := ctx.Track()
	if tr == ragel.TrackBase64 {
		return false
	}
	rawLen := ctx.TrackLen()
	if rawLen < 5 || rawLen > maxNumericView {
		return false
	}
	st := ctx.Stats()
	m := &st.RawByteMask
	var trim ragel.TrackTrimStats
	var hasTrim bool
	if tr == ragel.TrackRaw && st.BytesTotal == rawLen {
		trim, hasTrim = st.RawTrim, true
	} else if tr == ragel.TrackDecoded {
		m = &st.NormByteMask
		if st.HasDecoded && st.NormLen == rawLen {
			trim, hasTrim = st.NormTrim, true
		}
	}
	if hasTrim && trim.TrimLen > 0 && trim.FirstNonWS == trim.LeadWS && trim.LeadWS >= 0 && trim.LastNonWS == rawLen-1-trim.TrailWS && trim.TrailWS >= 0 && trim.LastNonWS+1-trim.FirstNonWS == trim.TrimLen {
		if trim.TrimLen < 5 {
			return false
		}
		b0 := trim.FirstByte
		if (m[2]|m[3]) != 0 || m[0]&(1<<'\r') != 0 {
			switch b0 {
			case '{', '$', '#', '%', '*', '@', '<', '_':
				return true
			}
			return b0 >= 0x80
		}
		switch b0 {
		case '{', '$', '#', '%', '*':
			if trim.LastByte != '}' {
				return false
			}
		case '@':
			if trim.LastByte != '}' && trim.LastByte != ')' {
				return false
			}
		case '<':
			if trim.LastByte != '>' {
				return false
			}
		case '_':
			if trim.TrimLen < 9 || trim.LastByte != '_' {
				return false
			}
		default:
			return false
		}
	}
	b0, b1, bn2, last, n, ok := ctx.TrimEdgeBytes()
	if !ok || n < 5 {
		return false
	}
	if (m[2]|m[3]) != 0 || m[0]&(1<<'\r') != 0 {
		switch b0 {
		case '{', '$', '#', '%', '*', '@', '<', '_':
			return true
		}
		return b0 >= 0x80
	}
	switch b0 {
	case '{':
		return (b1 == '{' || b1 == '%') && last == '}'
	case '$', '#', '%', '*':
		return b1 == '{' && last == '}'
	case '@':
		return b1 == '{' && last == '}' || b1 == '(' && last == ')'
	case '<':
		return (b1 == '%' || b1 == '#') && last == '>'
	case '_':
		return n >= 9 && b1 == '_' && bn2 == '_' && last == '_'
	}
	return false
}

func canScalarTemplateFold(m *[4]uint64) bool {
	return (m[2] != 0 && m[3] == 0) || m[3]&(scalarFoldAllowedLeadMask3|(uint64(1)<<(0xe5-192))) != 0 || maskHas(m, '\r')
}

func canScalarTemplateMask(n int, m *[4]uint64) bool {
	if n < 5 || n > maxNumericView {
		return false
	}
	if canScalarTemplateFold(m) {
		return true
	}
	return (maskHas(m, '{') && maskHas(m, '}')) ||
		(maskHas(m, '@') && maskHas(m, '(') && maskHas(m, ')')) ||
		(maskHas(m, '<') && maskHas(m, '>') && (maskHas(m, '%') || maskHas(m, '#')))
}

func scalarTemplateMasked(b []byte, m *[4]uint64) (string, bool) {
	if m != nil && !canScalarTemplateMask(len(b), m) {
		return "", false
	}
	if res, ok := secVecTemplateRules.frame.ExtractBytes(b, false); ok {
		if role := secVecTemplateRules.evalFrame(&res); role != "" {
			return role, false
		}
	}
	if m != nil && !canScalarTemplateFold(m) {
		return "", false
	}
	if res, ok := secVecTemplateRules.frame.ExtractBytes(b, true); ok {
		return secVecTemplateRules.evalFrame(&res), true
	}
	return "", false
}

func scalarTemplate(b []byte) (string, bool) {
	return scalarTemplateMasked(b, nil)
}

func templateOperation(b []byte) string {
	res, ok := secVecTemplateRules.frame.ExtractRawBytes(b)
	if !ok {
		return ""
	}
	return secVecTemplateRules.evalFrame(&res)
}

func (d *docContextTrackState) templateScalar(ctx *ragel.ActionCtx) {
	if !templateScalarCandidate(ctx) {
		return
	}
	role := ""
	converted := false
	if res, ok := secVecTemplateRules.frame.ExtractTrack(ctx, false); ok {
		role = secVecTemplateRules.evalFrame(&res)
	}
	if role == "" {
		if res, ok := secVecTemplateRules.frame.ExtractTrack(ctx, true); ok {
			role = secVecTemplateRules.evalFrame(&res)
			converted = true
		}
	}
	switch role {
	case "template_arithmetic":
		ctx.SetFlag(d.spec.flags.templateProduct)
		ctx.SetSlotMax(d.spec.slots.arithProbeScore, 90)
	case "template_runtime":
		ctx.SetFlag(d.spec.flags.templateRuntime)
	default:
		return
	}
	if converted {
		ctx.SetFlag(d.spec.flags.templateFolded)
	}
}

func (r *secVecTmplRules) evalFrame(res *ragel.TemplateFrameResult) string {
	expr := res.Body[:res.Len]
	if res.Kind == ragel.TemplateFrameAngleHash {
		if len(expr) <= 7 || !tmHasPrefixFold(expr, "assign") || !tmIsSpace(expr[6]) {
			return ""
		}
		expr = trimScalar(expr[6:])
		lhs, rhs, eq := tmTakeOperand(expr, '=')
		if !eq {
			return ""
		}
		lhs = trimScalar(lhs)
		rhs = trimScalar(rhs)
		if res.Converted && (templateProduct(rhs, 1) || len(rhs) >= 5 && (rhs[0] == '"' || rhs[0] == '\'') && rhs[len(rhs)-1] == rhs[0] && templateProduct(rhs[1:len(rhs)-1], 1)) {
			return "template_arithmetic"
		}
		if r.evalRuntime(rhs, false, res.Converted) || (r.hasUnit(lhs, uint64(fieldplan.UnitNativeName)) && len(rhs) >= 1) {
			return "template_runtime"
		}
		return ""
	}
	if templateProduct(expr, 1) {
		return "template_arithmetic"
	}
	if res.Preproc && len(expr) >= 1 && scriptLocal != nil {
		sc := tmScript{b: expr}
		if sc.lex(scriptLocal) && sc.n >= 1 {
			return "template_runtime"
		}
	}
	if res.Kind == ragel.TemplateFrameStmtTag {
		if r.evalStmtTag(expr, res.Converted) {
			return "template_runtime"
		}
		return ""
	}
	if r.evalRuntime(expr, res.Kind == ragel.TemplateFrameDoubleBrace, res.Converted) {
		return "template_runtime"
	}
	return ""
}

func (r *secVecTmplRules) evalStmtTag(expr []byte, converted bool) bool {
	if scriptLocal == nil {
		return false
	}
	sc := tmScript{b: expr}
	if !sc.lex(scriptLocal) || sc.n == 0 {
		return false
	}
	if sc.n == 1 {
		if r.wordHas(&sc, 0, tmBitStmtSolo) || converted && r.wordHas(&sc, 0, tmBitStmtConvSolo) {
			return true
		}
	}
	if sc.word(0, "import") && sc.n >= 2 && sc.kind(1) == ragel.ScriptIdentifierToken {
		return true
	}
	if sc.word(0, "from") && sc.n >= 4 && sc.kind(1) == ragel.ScriptIdentifierToken && sc.word(2, "import") && sc.kind(3) == ragel.ScriptIdentifierToken {
		return true
	}
	if sc.n == 2 && sc.word(0, "templatetag") && r.wordHas(&sc, 1, tmBitStmtTagArg) {
		return true
	}
	if sc.n == 2 && sc.word(0, "load") && sc.kind(1) == ragel.ScriptIdentifierToken {
		return true
	}
	if sc.n == 2 && r.wordHas(&sc, 0, tmBitStmtStringVerb) && sc.kind(1) == ragel.ScriptQuotedToken {
		return true
	}
	if sc.word(0, "include") && sc.n == 2 && sc.kind(1) == ragel.ScriptQuotedToken {
		target := sc.text(1)
		if tmIndexByte(target, '.') < 0 {
			return true
		}
		if tmHasPrefixFold(target, "/etc/") || tmHasPrefixFold(target, "/proc/") || tmHasPrefixFold(target, "file://") {
			return true
		}
	}
	return false
}

func (r *secVecTmplRules) evalSpecialSyntax(expr []byte, doubleBrace bool) bool {
	if len(expr) < 3 {
		return false
	}
	if doubleBrace {
		if sliceHasPrefixASCII(expr, "#blockHelperMissing") || tmHasPrefixFold(expr, "lookup this ") || tmHasPrefixFold(expr, "log ") {
			return true
		}
		if eqFoldASCII(expr, "log") {
			return true
		}
		if tmHasPrefixFold(expr, "!--") && tmHasSuffixFold(expr, "--") {
			return true
		}
		hasTrigger := tmIndexByte(expr, '(') >= 0 || tmHasPrefixFold(expr, "lookup ") || tmHasPrefixFold(expr, "#with ")
		if hasTrigger && tmHasTokenFold(expr, "lookup") {
			if tmHasTokenFold(expr, `"constructor"`) || tmHasTokenFold(expr, `'constructor'`) ||
				tmHasTokenFold(expr, `"__proto__"`) || tmHasTokenFold(expr, `'__proto__'`) {
				return true
			}
		}
		if tmHasPrefixFold(expr, "call .") && len(expr) > 6 && tmIsAlpha(expr[6]) {
			return true
		}
		if tmHasPrefixFold(expr, "printf ") && tmIndexByte(expr, '"') > 0 {
			return true
		}
	} else {
		if (expr[0] == '"' || expr[0] == '\'') && tmIndexByte(expr, '.') < 0 {
			return true
		}
		if expr[0] == '#' && len(expr) >= 2 && tmIsAlpha(expr[1]) && r.hasUnit(expr[1:], uint64(fieldplan.UnitNativeName)) {
			return true
		}
	}
	if tmIndexByte(expr, '@') >= 0 {
		for i := 0; i+8 < len(expr); i++ {
			if expr[i] == '@' && tmIsAlpha(expr[i+1]) {
				j := i + 2
				dots := 0
				for j < len(expr) && (tmIsAlpha(expr[j]) || tmIsDigit(expr[j]) || expr[j] == '.' || expr[j] == '_' || expr[j] == '$') {
					if expr[j] == '.' {
						dots++
					}
					j++
				}
				if dots >= 1 && j+1 < len(expr) && expr[j] == '@' && (tmIsAlpha(expr[j+1]) || expr[j+1] == '_') {
					return true
				}
			}
		}
	}
	if tmIndexByte(expr, '#') >= 0 {
		if tmHasTokenFold(expr, "MethodAccessor") || tmHasTokenFold(expr, "_memberAccess") || tmHasTokenFold(expr, "#request.getSession") {
			return true
		}
	}
	if q := tmIndexByte(expr, '?'); q > 0 && q+4 <= len(expr) {
		tail := expr[q+1:]
		if eqFoldASCII(tail, "eval") || eqFoldASCII(tail, "interpret") ||
			tmHasPrefixFold(tail, "new(") || tmHasPrefixFold(tail, "eval(") || tmHasPrefixFold(tail, "interpret(") {
			return true
		}
	}
	if tmIndexByte(expr, '(') > 0 && (expr[0] == 'T' || tmIndexSub(expr, "T(") >= 0) {
		for i := 0; i+8 < len(expr); i++ {
			if expr[i] == 'T' && expr[i+1] == '(' && (i == 0 || !tmIsAlpha(expr[i-1])) {
				closeIdx := tmIndexByte(expr[i+2:], ')')
				if closeIdx >= 8 && closeIdx <= 64 {
					inner := expr[i+2 : i+2+closeIdx]
					dots, high := 0, 0
					for _, c := range inner {
						if c == '.' {
							dots++
						} else if c >= 0x80 {
							high++
						}
					}
					if dots >= 2 && high >= 2 {
						return true
					}
				}
			}
		}
	}
	if tmHasPrefixFold(expr, "run ") && len(expr) >= 7 {
		arg := trimScalar(expr[4:])
		if len(arg) >= 3 && (arg[0] == '\'' || arg[0] == '"') && arg[len(arg)-1] == arg[0] && r.isShellBody(arg[1:len(arg)-1]) {
			return true
		}
	}
	return false
}

func (r *secVecTmplRules) evalRuntime(expr []byte, doubleBrace, converted bool) bool {
	if r.evalSpecialSyntax(expr, doubleBrace) {
		return true
	}
	if scriptLocal == nil {
		return false
	}
	sc := tmScript{b: expr}
	if !sc.lex(scriptLocal) || sc.n == 0 {
		return false
	}
	if (doubleBrace || converted) && sc.n == 1 && (r.wordHas(&sc, 0, tmBitDoubleBraceRoot) || (doubleBrace && sc.kind(0) == '.')) {
		return true
	}
	if !doubleBrace && sc.n == 1 && sc.word(0, "session") {
		return true
	}
	if r.evalTemplateRead(&sc) || r.evalProcessLaunch(&sc) {
		return true
	}
	return r.evalTemplateCall(&sc)
}

func (r *secVecTmplRules) evalTemplateRead(sc *tmScript) bool {
	if sc.n >= 3 && sc.kind(1) == '.' && sc.kind(0) == ragel.ScriptIdentifierToken && sc.kind(2) == ragel.ScriptIdentifierToken {
		if sc.word(0, "pageContext") {
			if sc.word(2, "request") {
				if sc.n == 5 && sc.kind(3) == '.' && r.wordHas(sc, 4, tmBitPageCtxExcl) {
					return false
				}
				return true
			}
			if r.wordHas(sc, 2, tmBitPageCtxProp) {
				return true
			}
		} else if sc.word(0, "_self") && sc.word(2, "env") {
			return true
		} else if sc.n == 3 {
			if (sc.word(0, "request") && r.wordHas(sc, 2, tmBitReqProp3)) ||
				(sc.word(0, "process") && sc.word(2, "env")) ||
				(sc.word(0, "os") && sc.word(2, "environ")) ||
				(sc.word(0, "self") && sc.word(2, "class")) {
				return true
			}
		}
	}
	if sc.n >= 1 && sc.word(0, "applicationScope") && (sc.n == 1 || sc.kind(1) == '.' || sc.kind(1) == '[') {
		return true
	}
	if sc.n == 2 && sc.kind(0) == '.' && r.wordHas(sc, 1, tmBitDotProp2) {
		return true
	}
	if sc.n == 3 && sc.word(0, "param") && sc.kind(1) == '.' && sc.kind(2) == ragel.ScriptIdentifierToken {
		return true
	}
	if sc.n == 3 && sc.kind(0) == ragel.ScriptIdentifierToken && sc.kind(1) == '.' && r.wordHas(sc, 2, tmBitAnyIdentMem) {
		return true
	}
	if !r.wordHas(sc, 0, tmBitConfigRoot) {
		return false
	}
	switch {
	case sc.kind(1) == '.' && sc.kind(2) == ragel.ScriptIdentifierToken:
		if sc.n == 5 && sc.kind(3) == '(' && sc.kind(4) == ')' && r.wordHas(sc, 2, tmBitConfigNoArg) {
			return true
		}
		if sc.n == 6 && sc.word(2, "get") && sc.kind(3) == '(' && sc.kind(4) == ragel.ScriptQuotedToken && sc.kind(5) == ')' {
			return r.isSensitiveKey(sc.text(4))
		}
		return sc.n == 3 && r.isSensitiveKey(sc.text(2))
	case sc.n == 4 && sc.kind(1) == '[' && sc.kind(2) == ragel.ScriptQuotedToken && sc.kind(3) == ']':
		return r.isSensitiveKey(sc.text(2))
	}
	return false
}

func (r *secVecTmplRules) isSensitiveKey(name []byte) bool {
	if len(name) == 0 || len(name) > 80 || !tmIsAlpha(name[0]) || name[len(name)-1] == '_' {
		return false
	}
	sensitive := false
	for len(name) > 0 {
		part, tail, _ := tmTakeOperand(name, '_')
		if len(part) == 0 {
			return false
		}
		for _, c := range part {
			if !tmIsAlpha(c) && !tmIsDigit(c) {
				return false
			}
		}
		if r.words.Classify(part)&tmBitSensitiveKey != 0 ||
			(eqFoldASCII(part, "private") && eqFoldASCII(tail, "key")) {
			sensitive = true
		}
		name = tail
	}
	return sensitive
}

func (r *secVecTmplRules) evalProcessLaunch(sc *tmScript) bool {
	n := sc.n
	if sc.kind(n-1) == ';' {
		n--
	}
	i := 0
	qualified := sc.kind(1) == '.'
	if qualified {
		i = 2
	}
	if sc.kind(i+1) != '(' || int(sc.t[i+1].Mate) != n-1 {
		return false
	}
	a, z := i+2, n-1
	if (!qualified || r.wordHas(sc, 0, tmBitSpawnRecv)) && r.wordHas(sc, i, tmBitSpawnFn) {
		if sc.kind(a) != ragel.ScriptQuotedToken {
			return false
		}
		if a+1 == z {
			return qualified && r.hasUnit(sc.text(a), uint64(fieldplan.UnitOperation))
		}
		if sc.kind(a+1) != ',' || sc.kind(a+2) != '[' || int(sc.t[a+2].Mate) != z-1 {
			return false
		}
		return r.evalShellCall(sc, a, a+3, z-1)
	}
	if qualified && sc.word(0, "subprocess") && r.wordHas(sc, i, tmBitSubprocFn) {
		if sc.kind(a) == '[' && int(sc.t[a].Mate) == z-1 && sc.kind(a+1) == ragel.ScriptQuotedToken {
			if a+2 == z-1 {
				return r.hasUnit(sc.text(a+1), uint64(fieldplan.UnitOperation))
			}
			return sc.kind(a+2) == ',' && r.evalShellCall(sc, a+1, a+3, z-1)
		}
		if sc.kind(a) != ragel.ScriptQuotedToken || sc.kind(a+1) != ',' || !sc.word(a+2, "shell") || sc.kind(a+3) != '=' || !sc.word(a+4, "true") || z != a+5 {
			return false
		}
		return r.isShellBody(sc.text(a))
	}
	if qualified {
		if (sc.word(0, "os") && r.wordHas(sc, i, tmBitOsMethod)) ||
			(sc.word(0, "child_process") && r.wordHas(sc, i, tmBitExecMethod)) {
			return sc.kind(a) == ragel.ScriptQuotedToken && a+1 == z && r.isShellBody(sc.text(a))
		}
	}
	return false
}

func (r *secVecTmplRules) evalShellCall(sc *tmScript, prog, a, z int) bool {
	if a+3 != z || sc.kind(a) != ragel.ScriptQuotedToken || sc.kind(a+1) != ',' || sc.kind(a+2) != ragel.ScriptQuotedToken {
		return false
	}
	name, flag := sc.text(prog), sc.text(a)
	switch {
	case r.shellCls != nil && r.shellCls.Classify(name)&r.shellMask != 0:
		if !tmEqExact(flag, "-c") {
			return false
		}
	case r.winCls != nil && r.winCls.Classify(name)&r.winMask != 0:
		if !eqFoldASCII(flag, "/c") {
			return false
		}
	default:
		return false
	}
	return r.isShellBody(sc.text(a + 2))
}

func (r *secVecTmplRules) evalTemplateCall(sc *tmScript) bool {
	n := sc.n
	if n == 1 && sc.kind(0) == ragel.ScriptQuotedToken && sc.b[sc.t[0].Start] == 0x60 {
		return r.isShellBody(sc.text(0))
	}
	for i := 0; i < n; i++ {
		if sc.kind(i) != ragel.ScriptIdentifierToken {
			continue
		}
		// constructor.constructor('return process')().env
		if sc.property(i, "constructor", "constructor") && sc.kind(i+3) == '(' && sc.kind(i+4) == ragel.ScriptQuotedToken &&
			sc.kind(i+5) == ')' && sc.kind(i+6) == '(' && sc.kind(i+7) == ')' && sc.kind(i+8) == '.' && sc.word(i+9, "env") {
			body := tmScript{b: sc.text(i + 4)}
			if body.lex(scriptLocal) && body.word(0, "return") && body.word(1, "process") && (body.n == 2 || body.n == 3 && body.kind(2) == ';') {
				return true
			}
		}
		if sc.kind(i+1) != '(' {
			continue
		}
		end := int(sc.t[i+1].Mate)
		if sc.word(i, "execute") && end == i+2 && sc.kind(i-1) == '.' {
			arg := i - 2
			if sc.kind(arg) == ']' && sc.kind(arg-2) == '[' {
				arg--
			}
			if sc.kind(arg) == ragel.ScriptQuotedToken && r.isShellBody(sc.text(arg)) {
				return true
			}
		}
		if end == i+3 && sc.kind(i+2) == ragel.ScriptQuotedToken && r.isLauncher(sc, i) && r.isShellBody(sc.text(i+2)) {
			return true
		}
		if i >= 5 && sc.word(i-5, "new") && sc.kind(i-3) == '.' && sc.kind(i-2) == ragel.ScriptIdentifierToken && sc.kind(i-1) == '.' {
			if sc.word(i-4, "java") {
				if sc.word(i-2, "net") || sc.word(i-2, "io") || sc.word(i-2, "nio") ||
					(sc.word(i-2, "lang") && r.wordHas(sc, i, tmBitReflectLangCls)) {
					return true
				}
			} else if sc.word(i-4, "javax") && (sc.word(i-2, "script") || sc.word(i-2, "naming")) {
				return true
			}
		}
		if n == 5 && i == 2 && sc.kind(0) == ragel.ScriptQuotedToken && sc.kind(1) == '.' && sc.word(2, "toString") && end == 4 {
			return true
		}
		if sc.kind(i-1) == '.' {
			if r.wordHas(sc, i, tmBitDotCall) ||
				(sc.word(i, "inspect") && sc.word(i-2, "class")) ||
				(sc.word(i, "get") && sc.word(i-2, "beans") && end == i+3 && sc.kind(i+2) == ragel.ScriptQuotedToken) {
				return true
			}
		}
	}
	return false
}

func (r *secVecTmplRules) isModuleReceiver(sc *tmScript, end int, module, loader string) bool {
	if sc.word(end, module) {
		return true
	}
	if sc.kind(end-1) != ragel.ScriptQuotedToken || !eqFoldASCII(sc.text(end-1), module) {
		return false
	}
	return sc.kind(end) == ']' && sc.kind(end-2) == '[' && r.wordHas(sc, end-3, tmBitAnyIdentMem) ||
		sc.kind(end) == ')' && sc.kind(end-2) == '(' && sc.word(end-3, loader)
}

func (r *secVecTmplRules) isRuntimeReceiver(sc *tmScript, end int) bool {
	if sc.kind(end) != ')' || sc.kind(end-1) != '(' || !sc.word(end-2, "getRuntime") || sc.kind(end-3) != '.' {
		return false
	}
	if sc.word(end-4, "Runtime") {
		return true
	}
	if sc.kind(end-4) != ')' {
		return false
	}
	open := int(sc.t[end-4].Mate)
	return sc.word(open-1, "forName") && open+2 == end-4 && sc.kind(open+1) == ragel.ScriptQuotedToken && eqFoldASCII(sc.text(open+1), "java.lang.Runtime") ||
		sc.word(open-1, "T") && open+6 == end-4 && sc.property(open+1, "java", "lang") && sc.kind(open+4) == '.' && sc.word(open+5, "Runtime")
}

func (r *secVecTmplRules) isLauncher(sc *tmScript, i int) bool {
	if i == 0 {
		return r.wordHas(sc, i, tmBitBareLauncher)
	}
	if sc.kind(i-1) != '.' {
		return false
	}
	if r.isModuleReceiver(sc, i-2, "os", "__import__") {
		return r.wordHas(sc, i, tmBitOsMethod)
	}
	if (sc.word(i-2, "io") && sc.word(i, "popen")) || (sc.word(i-2, "kernel") && sc.word(i, "system")) {
		return true
	}
	if !r.wordHas(sc, i, tmBitExecMethod) {
		return false
	}
	return r.isModuleReceiver(sc, i-2, "child_process", "require") ||
		sc.word(i, "exec") && r.isRuntimeReceiver(sc, i-2)
}

func (r *secVecTmplRules) hasUnit(w []byte, mask uint64) bool {
	if r.unitLex == nil || len(w) == 0 {
		return false
	}
	u := r.unitLex.Classify(w)
	if len(w) > 128 {
		u &^= uint64(fieldplan.UnitOperation)
	}
	return u&mask != 0
}

func (r *secVecTmplRules) isShellBody(b []byte) bool {
	b = trimScalar(b)
	if len(b) == 0 || len(b) > 256 {
		return false
	}
	if r.hasUnit(b, uint64(fieldplan.UnitOperation)) {
		return true
	}
	w0, rest := tmProgramWord(b)
	if r.words.Classify(w0)&tmBitShellReader != 0 && len(rest) > 0 && r.hasUnit(rest, uint64(fieldplan.UnitFile)) {
		return true
	}
	if r.words.Classify(w0)&tmBitShellPipe != 0 && len(rest) > 0 {
		flag, arg := tmProgramWord(rest)
		if tmEqExact(flag, "-c") && len(arg) > 0 {
			if len(arg) >= 2 && (arg[0] == '\'' || arg[0] == '"') && arg[len(arg)-1] == arg[0] {
				arg = arg[1 : len(arg)-1]
			}
			if r.hasUnit(arg, uint64(fieldplan.UnitOperation)) {
				return true
			}
		}
	}
	if pipe := tmIndexByte(b, '|'); pipe > 0 && pipe+1 < len(b) {
		lhs := trimScalar(b[:pipe])
		rhs := trimScalar(b[pipe+1:])
		lw, _ := tmProgramWord(lhs)
		rw, _ := tmProgramWord(rhs)
		if r.words.Classify(lw)&tmBitShellTransfer != 0 && r.words.Classify(rw)&tmBitShellPipe != 0 {
			return true
		}
	}
	first, second, ok := tmTakeOperand(b, ';')
	if !ok || !r.hasUnit(trimScalar(second), uint64(fieldplan.UnitOperation)) {
		return false
	}
	fTrim := trimScalar(first)
	if r.hasUnit(fTrim, uint64(fieldplan.UnitOperation)) {
		return true
	}
	name, arg := tmProgramWord(fTrim)
	return tmEqExact(name, "echo") && (len(arg) == 0 || r.hasUnit(arg, uint64(fieldplan.UnitNativeName)))
}

func (r *secVecTmplRules) wordHas(sc *tmScript, i int, mask uint64) bool {
	return sc.kind(i) == ragel.ScriptIdentifierToken && r.words.Classify(sc.text(i))&mask != 0
}

type tmScript struct {
	b []byte
	t [96]ragel.ScriptToken
	n int
}

func (sc *tmScript) lex(plan *ragel.ScriptPlan) bool {
	r := plan.Start(sc.t[:])
	r.StopUnsupported = true
	f := r.Feed(sc.b, true)
	sc.n = f.Count
	return f.Status == 0 && sc.n > 0
}

func (sc *tmScript) kind(i int) byte {
	if i < 0 || i >= sc.n {
		return 0
	}
	return sc.t[i].Kind
}

func (sc *tmScript) text(i int) []byte {
	if i < 0 || i >= sc.n {
		return nil
	}
	t := sc.t[i]
	if t.Kind == ragel.ScriptQuotedToken {
		return sc.b[t.Start+1 : t.End-1]
	}
	return sc.b[t.Start:t.End]
}

func (sc *tmScript) word(i int, w string) bool {
	return sc.kind(i) == ragel.ScriptIdentifierToken && eqFoldASCII(sc.text(i), w)
}

func (sc *tmScript) property(i int, obj, prop string) bool {
	return sc.word(i, obj) && sc.kind(i+1) == '.' && sc.word(i+2, prop)
}

func tmIsSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'
}

func tmIsAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func tmIsDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func tmIndexByte(b []byte, c byte) int {
	for i := 0; i < len(b); i++ {
		if b[i] == c {
			return i
		}
	}
	return -1
}

func tmTakeOperand(b []byte, sep byte) ([]byte, []byte, bool) {
	if i := tmIndexByte(b, sep); i >= 0 {
		return b[:i], b[i+1:], true
	}
	return b, nil, false
}

func tmProgramWord(b []byte) ([]byte, []byte) {
	b = trimScalar(b)
	i := 0
	for i < len(b) && !tmIsSpace(b[i]) {
		i++
	}
	return b[:i], trimScalar(b[i:])
}

func tmEqExact(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(b); i++ {
		if b[i] != s[i] {
			return false
		}
	}
	return true
}

func tmHasPrefixFold(b []byte, pref string) bool {
	if len(b) < len(pref) {
		return false
	}
	return eqFoldASCII(b[:len(pref)], pref)
}

func tmHasSuffixFold(b []byte, suf string) bool {
	if len(b) < len(suf) {
		return false
	}
	return eqFoldASCII(b[len(b)-len(suf):], suf)
}

func tmIndexSub(b []byte, sub string) int {
	if len(sub) == 0 || len(b) < len(sub) {
		return -1
	}
	first := sub[0]
	for i := 0; i+len(sub) <= len(b); i++ {
		if b[i] == first && tmEqExact(b[i:i+len(sub)], sub) {
			return i
		}
	}
	return -1
}

func tmHasTokenFold(b []byte, sub string) bool {
	if len(sub) == 0 || len(b) < len(sub) {
		return false
	}
	f0 := svLowerByte(sub[0])
	for i := 0; i+len(sub) <= len(b); i++ {
		if svLowerByte(b[i]) == f0 && eqFoldASCII(b[i:i+len(sub)], sub) {
			return true
		}
	}
	return false
}
