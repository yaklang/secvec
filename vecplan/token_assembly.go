package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// TokenAssembly shares the compiled spelling and binding declarations
// between stream actions and isolated, already delimited field checks.
func TokenAssembly() *ragel.TokenAssemblyPlan { return tokenAssembly }

var tokenAssembly = compileTokenAssembly()

func compileTokenAssembly() *ragel.TokenAssemblyPlan {
	nativeCls := fieldplan.NativeClassifier()
	unitLex, _ := fieldplan.UnitClassifiers()
	winCls, winMask := fieldplan.ProgramClassifierForRole("windows")

	statusMask := uint64(0)
	for _, role := range []string{"dir", "ipconfig", "systeminfo", "tasklist", "whoami", "hostname"} {
		if id := fieldplan.NativeRoleID(role); id >= 0 {
			statusMask |= uint64(1) << uint(id)
		}
	}

	return ragel.CompileTokenAssemblyPlan(ragel.TokenAssemblySpec{
		MaxBytes: 512,
		URIPlan:  fieldplan.PercentDecoders().URIText,
		FormPlan: fieldplan.PercentDecoders().FormText,
		Slice: ragel.TokenSliceSpec{
			EnvNames:  []string{"PATH", "SHELL", "HOME", "USER", "LOGNAME", "HOSTNAME", "PWD", "OLDPWD", "BASH", "BASH_VERSION", "PS1", "PS2", "TERM", "LANG", "TMPDIR"},
			SepName:   "IFS",
			MinSlices: 2,
			MaxSlices: 24,
		},
		Binding: ragel.TokenBindingSpec{
			BindEnvNames:       []string{"TEMP", "TMP", "PATH", "PATHEXT", "COMSPEC", "WINDIR", "SYSTEMROOT", "USERPROFILE", "APPDATA"},
			WinShellClassifier: winCls,
			WinShellMask:       winMask,
			VarClassifier:      unitLex,
			VarMask:            uint64(fieldplan.UnitVariable),
			StatusClassifier:   nativeCls,
			StatusMask:         statusMask,
			DelayedFlag:        "/v:on",
			ExecFlag:           "/c",
			LoopKeyword:        "for",
			LoopCaptureFlag:    "/f",
			LoopInKeyword:      "in",
			LoopDoKeyword:      "do",
			LoopEchoKeyword:    "echo",
			AssignKeyword:      "set",
			CallKeyword:        "call",
			PingCmds:           []string{"ping", "ping.exe"},
			LookupCmds:         []string{"nslookup", "nslookup.exe"},
		},
	})
}
