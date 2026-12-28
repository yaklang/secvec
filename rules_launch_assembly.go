package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// A shell can build the word in program position from fragments. Keep
// the role of the whole expression without expanding any environment
// variable or guessing which executable the resulting word would name.
func assemblyCandidate(c *ragel.ActionCtx) bool {
	if c.Track() == ragel.TrackBase64 || len(c.TrackBytes()) < 5 || len(c.TrackBytes()) > 512 {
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
	b := c.TrackBytes()
	// Case, punctuation and quoting have meaning to the shell. Reuse
	// the raw spelling, replaying only a complete transport escape.
	var buf [3 * 512]byte
	mask := c.Stats().RawByteMask
	if c.Track() == ragel.TrackDecoded {
		if c.Stats().URLEncBytes == 0 {
			if c.Stats().HexUniEsc == 0 || c.Stats().NestedLayers > 1 {
				return
			}
			mask = c.Stats().NormByteMask
		} else {
			raw := c.RawInput()
			if len(raw) == 0 || len(raw) > len(buf) || c.Stats().NestedLayers > 1 {
				return
			}
			plan := uriTextPlan
			if c.Stats().QueryPlusDecoded {
				plan = formTextPlan
			}
			view := plan.Project(buf[:0], raw, c.Scratch())
			decoded, seen, ok, _ := view.Read(plan)
			mask = seen
			if !ok || len(decoded) > 512 {
				return
			}
			b = decoded
		}
	}
	// Only the mask of this spelling can exclude a marked word.
	marks := mask[1]&(1<<(0x60&63)|1<<('^'&63)) != 0
	switch assemblyFromFacts(trimScalar(b), marks) {
	case "environment_word_assembly":
		c.SetFlag(d.spec.flags.sliceProgram)
	case "escaped_native_word":
		c.SetFlag(d.spec.flags.nativeWord)
	case "native_program_binding":
		c.SetFlag(d.spec.flags.nativeBinding)
	}
}

func assembledProgram(b []byte) string { return assemblyFromFacts(b, true) }

func assemblyFromFacts(b []byte, marks bool) string {
	if sliceProgram(b) {
		return "environment_word_assembly"
	}
	if marks && escapedNativeProgram(b) {
		return "escaped_native_word"
	}
	if nativeBinding(b) {
		return "native_program_binding"
	}
	return ""
}

func shellEnvironment(v []byte) bool {
	switch string(v) {
	case "PATH", "SHELL", "HOME", "USER", "LOGNAME", "HOSTNAME", "PWD", "OLDPWD", "BASH", "BASH_VERSION", "PS1", "PS2", "TERM", "LANG", "TMPDIR":
		return true
	}
	return false
}

func sliceProgram(b []byte) bool {
	n := 0
	for operandStarts(b, "${") {
		if n == 24 {
			return false
		}
		part, rest, closed := takeOperand(b[2:], '}')
		if !closed || len(part) > 40 {
			return false
		}
		if n >= 2 && string(part) == "IFS" {
			return shortSwitch(rest)
		}
		name, args, split := takeOperand(part, ':')
		if !split || !shellEnvironment(name) {
			return false
		}
		off, size, found := takeOperand(args, ':')
		if !found || string(size) != "1" || len(off) == 0 || len(off) > 5 || !fieldplan.TokenUnit(off).HasAny(fieldplan.UnitDecimal) {
			return false
		}
		n++
		b = rest
	}
	if n < 2 {
		return false
	}
	return len(b) == 0 || (b[0] == ' ' || b[0] == '\t') && shortSwitch(trimScalar(b))
}

func shortSwitch(b []byte) bool {
	if len(b) < 2 || len(b) > 12 || b[0] != '-' {
		return false
	}
	for _, c := range b[1:] {
		if !isASCIIAlphaByte(c) {
			return false
		}
	}
	return true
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
