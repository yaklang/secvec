package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

var secVecTemplateExprPlan = compileSecVecTemplateExprPlan()

func compileSecVecTemplateExprPlan() *ragel.TemplateExprPlan {
	unitLex, _ := fieldplan.UnitClassifiers()
	shellCls, shellMask := fieldplan.ProgramClassifierForRole("shell")
	winCls, winMask := fieldplan.ProgramClassifierForRole("windows")

	return ragel.CompileTemplateExprPlan(ragel.TemplateExprSpec{
		MaxBytes:            maxNumericView,
		FoldPlan:            scalarFoldPlan,
		ScriptPlan:          scriptLocal,
		UnitClassifier:      unitLex,
		UnitNativeNameBit:   uint64(fieldplan.UnitNativeName),
		UnitOpBit:           uint64(fieldplan.UnitOperation),
		UnitFileBit:         uint64(fieldplan.UnitFile),
		EchoWord:            "echo",
		ShellPipeCmds:       []string{"sh", "bash", "dash", "ash", "zsh", "ksh", "/bin/sh", "/bin/bash"},
		ShellReaderCmds:     []string{"cat", "head", "tail", "nl", "more", "less"},
		ShellTransferCmds:   []string{"curl", "wget"},
		AngleAssignKw:       "assign",
		PrintWrapFunc:       "print",
		DoubleBraceRoots:    []string{"config", "settings", "request", "self", "session"},
		ExprOnlyRoots:       []string{"session"},
		StmtSoloWords:       []string{"debug", "csrf_token"},
		StmtConvertedSolo:   []string{"config", "settings", "self"},
		StmtImportKw:        "import",
		StmtFromKw:          "from",
		StmtTagKw:           "templatetag",
		StmtTagArgs:         []string{"openblock", "openvariable", "closeblock", "closevariable"},
		StmtLoadKw:          "load",
		StmtStringVerbs:     []string{"now", "extends"},
		StmtIncludeKw:       "include",
		StmtIncludePrefixes: []string{"/etc/", "/proc/", "file://"},
		DBPrefixes:          []string{"#blockHelperMissing", "lookup this ", "log "},
		DBExact:             []string{"log"},
		DBLookupTriggerPref: []string{"lookup ", "#with "},
		DBLookupWord:        "lookup",
		DBLookupTargets:     []string{`"constructor"`, `'constructor'`, `"__proto__"`, `'__proto__'`},
		DBCallPrefix:        "call .",
		DBPrintfPrefix:      "printf ",
		HashTokens:          []string{"MethodAccessor", "_memberAccess", "#request.getSession"},
		BuiltinExact:        []string{"eval", "interpret"},
		BuiltinPrefixes:     []string{"new(", "eval(", "interpret("},
		SpaceShellPrefix:    "run ",
		PropPairs: []ragel.TemplatePropPair{
			{Obj: "pageContext", Prop: "request", ExcludeMember: []string{"contextPath", "locale", "requestURI", "scheme", "serverName"}},
			{Obj: "_self", Prop: "env"},
			{Obj: "pageContext", Prop: "servletContext"},
			{Obj: "pageContext", Prop: "session"},
			{Obj: "request", Prop: "environ", ExactLen3: true},
			{Obj: "request", Prop: "application", ExactLen3: true},
			{Obj: "request", Prop: "args", ExactLen3: true},
			{Obj: "request", Prop: "cookies", ExactLen3: true},
			{Obj: "request", Prop: "user", ExactLen3: true},
			{Obj: "process", Prop: "env", ExactLen3: true},
			{Obj: "os", Prop: "environ", ExactLen3: true},
			{Obj: "self", Prop: "class", ExactLen3: true},
		},
		RootOrMemberWords:     []string{"applicationScope"},
		DotProp2Words:         []string{"data_model", "globals", "main"},
		ParamRootWord:         "param",
		AnyIdentMembers:       []string{"__class__", "__globals__", "__builtins__"},
		ConfigRoots:           []string{"config", "settings"},
		ConfigNoArgMethods:    []string{"items", "keys", "values"},
		ConfigGetMethod:       "get",
		SensitiveKeyWords:     []string{"secret", "password", "credentials", "token"},
		SensitiveKeyPairLeft:  "private",
		SensitiveKeyPairRight: "key",
		DynCtorWord:           "constructor",
		ReturnKw:              "return",
		ProcessWord:           "process",
		EnvWord:               "env",
		ProcessSpec: ragel.TemplateProcessSpec{
			SpawnReceivers: []string{"child_process", "process"},
			SpawnFuncs:     []string{"spawn", "spawnSync", "execFile", "execFileSync"},
			SubprocObj:     "subprocess",
			SubprocFuncs:   []string{"run", "call", "check_call", "check_output", "Popen"},
			ShellArgKey:    "shell",
			ShellArgVal:    "true",
			DirectPairs: [][2]string{
				{"os", "system"}, {"os", "popen"}, {"os", "execute"},
				{"child_process", "exec"}, {"child_process", "execSync"},
			},
			ShellProgCls:  shellCls,
			ShellProgMask: shellMask,
			WinProgCls:    winCls,
			WinProgMask:   winMask,
			ShellFlag:     "-c",
			WinFlag:       "/c",
		},
		LauncherSpec: ragel.TemplateLauncherSpec{
			BareFuncs:        []string{"exec", "system", "popen"},
			ModuleName:       "os",
			ModuleLoader:     "__import__",
			ModuleMethods:    []string{"system", "popen", "execute"},
			DirectPairs:      [][2]string{{"io", "popen"}, {"kernel", "system"}},
			ExecMethods:      []string{"exec", "execSync"},
			ExecModule:       "child_process",
			ExecLoader:       "require",
			RuntimeClass:     "Runtime",
			RuntimeGetter:    "getRuntime",
			RuntimeExec:      "exec",
			ForNameFunc:      "forName",
			RuntimeFullName:  "java.lang.Runtime",
			TypeWrapperFunc:  "T",
			RuntimePkg1:      "java",
			RuntimePkg2:      "lang",
			StringExecMethod: "execute",
		},
		NewKw: "new",
		ReflectPkgs: []ragel.TemplateReflectPkg{
			{Pkg1: "java", Pkg2: "net"},
			{Pkg1: "java", Pkg2: "io"},
			{Pkg1: "java", Pkg2: "nio"},
			{Pkg1: "java", Pkg2: "lang", Classes: []string{"ProcessBuilder", "Runtime", "String"}},
			{Pkg1: "javax", Pkg2: "script"},
			{Pkg1: "javax", Pkg2: "naming"},
		},
		ToStringMethod:     "toString",
		DotCallMethods:     []string{"getRealPath", "getSession", "getServletContext"},
		ClassInspectObj:    "class",
		ClassInspectMethod: "inspect",
		BeansGetObj:        "beans",
		BeansGetMethod:     "get",
	})
}

func templateProduct(b []byte, min int) bool {
	return secVecTemplateExprPlan.EvalProductBytes(b, min)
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
	if tr == ragel.TrackDecoded {
		m = &st.NormByteMask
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

func mapTemplateExprKind(k ragel.TemplateExprKind) string {
	switch k {
	case ragel.TemplateExprArithmetic:
		return "template_arithmetic"
	case ragel.TemplateExprRuntime:
		return "template_runtime"
	default:
		return ""
	}
}

func scalarTemplate(b []byte) (string, bool) {
	k, converted := secVecTemplateExprPlan.EvalBytes(b)
	return mapTemplateExprKind(k), converted
}

func templateOperation(b []byte) string {
	return mapTemplateExprKind(secVecTemplateExprPlan.EvalOperationBytes(b))
}

func (d *docContextTrackState) templateScalar(ctx *ragel.ActionCtx) {
	if !templateScalarCandidate(ctx) {
		return
	}
	k, converted := secVecTemplateExprPlan.EvalTrack(ctx)
	switch k {
	case ragel.TemplateExprArithmetic:
		ctx.SetFlag(d.spec.flags.templateProduct)
		ctx.SetSlotMax(d.spec.slots.arithProbeScore, 90)
	case ragel.TemplateExprRuntime:
		ctx.SetFlag(d.spec.flags.templateRuntime)
	default:
		return
	}
	if converted {
		ctx.SetFlag(d.spec.flags.templateFolded)
	}
}

func templateOperationTrack(sc *ragel.Scratch, f *payloadFlagIDs) (ragel.TrackKind, string) {
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !sc.Stats.HasDecoded {
			break
		}
		role := ""
		switch {
		case sc.TrackHasFlag(tr, f.templateProduct):
			role = "template_arithmetic"
		case sc.TrackHasFlag(tr, f.templateRuntime):
			role = "template_runtime"
		default:
			continue
		}
		if sc.TrackHasFlag(tr, f.templateFolded) {
			return ragel.TrackDecoded, role
		}
		return tr, role
	}
	return 0, ""
}

func templateOperationTrackFacts(acts ragel.ActionFacts, st *ragel.StreamStats, f *payloadFlagIDs) (ragel.TrackKind, string) {
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			break
		}
		role := ""
		switch {
		case acts.Flag(tr, f.templateProduct):
			role = "template_arithmetic"
		case acts.Flag(tr, f.templateRuntime):
			role = "template_runtime"
		default:
			continue
		}
		if acts.Flag(tr, f.templateFolded) {
			return ragel.TrackDecoded, role
		}
		return tr, role
	}
	return 0, ""
}
