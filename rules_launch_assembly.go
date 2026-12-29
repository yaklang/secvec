package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

var secVecTokenAssemblyPlan = compileSecVecTokenAssemblyPlan()

func compileSecVecTokenAssemblyPlan() *ragel.TokenAssemblyPlan {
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
		URIPlan:  uriTextPlan,
		FormPlan: formTextPlan,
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

func assemblyCandidate(c *ragel.ActionCtx) bool {
	if n := c.TrackLen(); c.Track() == ragel.TrackBase64 || n < 5 || n > 512 {
		return false
	}
	m := &c.Stats().RawByteMask
	if c.Track() == ragel.TrackDecoded {
		m = &c.Stats().NormByteMask
	}
	return m[1]&(1<<(0x60&63)|1<<('^'&63)) != 0 ||
		m[0]&(1<<'%'|1<<'!') != 0 && m[0]&(1<<'&'|1<<'(') != 0 ||
		m[0]&(1<<'$'|1<<':') == 1<<'$'|1<<':' && m[1]&(1<<('{'&63)|1<<('}'&63)) == 1<<('{'&63)|1<<('}'&63)
}

func (d *docContextTrackState) commandAssembly(c *ragel.ActionCtx) {
	if !assemblyCandidate(c) {
		return
	}
	k := secVecTokenAssemblyPlan.EvalTrack(c)
	if k == ragel.TokenAssemblySlice {
		c.SetFlag(d.spec.flags.sliceProgram)
		return
	}
	if escapedNativeProgramTrack(c) {
		c.SetFlag(d.spec.flags.nativeWord)
		return
	}
	if k == ragel.TokenAssemblyBinding {
		c.SetFlag(d.spec.flags.nativeBinding)
	}
}

func assembledProgram(b []byte) string {
	b = trimScalar(b)
	if len(b) < 4 || len(b) > 512 {
		return ""
	}
	if secVecTokenAssemblyPlan.EvalSliceBytes(b) {
		return "environment_word_assembly"
	}
	if escapedNativeProgram(b) {
		return "escaped_native_word"
	}
	if secVecTokenAssemblyPlan.EvalBindingBytes(b) {
		return "native_program_binding"
	}
	return ""
}

func sliceProgram(b []byte) bool {
	return secVecTokenAssemblyPlan.EvalSliceBytes(b)
}

func assemblyTrack(sc *ragel.Scratch, f *payloadFlagIDs) (ragel.TrackKind, string) {
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !sc.Stats.HasDecoded {
			break
		}
		if sc.TrackHasFlag(tr, f.nativeWord) {
			return tr, "escaped_native_word"
		}
		if sc.TrackHasFlag(tr, f.nativeBinding) {
			return tr, "native_program_binding"
		}
		if sc.TrackHasFlag(tr, f.sliceProgram) {
			return tr, "environment_word_assembly"
		}
	}
	return 0, ""
}

func assemblyTrackFacts(acts ragel.ActionFacts, st *ragel.StreamStats, f *payloadFlagIDs) (ragel.TrackKind, string) {
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			break
		}
		if acts.Flag(tr, f.nativeWord) {
			return tr, "escaped_native_word"
		}
		if acts.Flag(tr, f.nativeBinding) {
			return tr, "native_program_binding"
		}
		if acts.Flag(tr, f.sliceProgram) {
			return tr, "environment_word_assembly"
		}
	}
	return 0, ""
}
