package secvec

import (
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Reuse the matched-delimiter token stream for process APIs. The role
// belongs to the complete call, not a method name in a string literal or
// a list of unbound arguments. Nothing is evaluated.
func (p *browserCode) processLaunch() bool {
	n := p.n
	if p.kind(n-1) == ';' {
		n--
	}
	i := 0
	qualified := p.kind(1) == '.'
	if qualified {
		i = 2
	}
	if p.kind(i+1) != '(' || int(p.t[i+1].Mate) != n-1 {
		return false
	}
	a, z := i+2, n-1
	switch {
	case (!qualified || p.word(0, "child_process") || p.word(0, "process")) && (p.word(i, "spawn") || p.word(i, "spawnSync") || p.word(i, "execFile") || p.word(i, "execFileSync")):
		if p.kind(a) != jsString {
			return false
		}
		if a+1 == z {
			return qualified && fieldplan.TokenUnit(p.text(a)).HasAny(fieldplan.UnitOperation)
		}
		if p.kind(a+1) != ',' || p.kind(a+2) != '[' || int(p.t[a+2].Mate) != z-1 {
			return false
		}
		return p.shellCall(a, a+3, z-1)
	case qualified && p.word(0, "subprocess") && (p.word(i, "run") || p.word(i, "call") || p.word(i, "check_call") || p.word(i, "check_output") || p.word(i, "Popen")):
		if p.kind(a) == '[' && int(p.t[a].Mate) == z-1 && p.kind(a+1) == jsString {
			if a+2 == z-1 {
				return fieldplan.TokenUnit(p.text(a + 1)).HasAny(fieldplan.UnitOperation)
			}
			return p.kind(a+2) == ',' && p.shellCall(a+1, a+3, z-1)
		}
		if p.kind(a) != jsString || p.kind(a+1) != ',' || !p.word(a+2, "shell") || p.kind(a+3) != '=' || !p.word(a+4, "true") || z != a+5 {
			return false
		}
		// With shell enabled, accept a closed command or a list of
		// literal operations. Never borrow text after the call's end.
		return explicitShellBody(p.text(a))
	case qualified && ((p.word(0, "os") && (p.word(i, "system") || p.word(i, "popen") || p.word(i, "execute"))) ||
		p.word(0, "child_process") && (p.word(i, "exec") || p.word(i, "execSync"))):
		return p.kind(a) == jsString && a+1 == z && explicitShellBody(p.text(a))
	}
	return false
}

func (p *browserCode) shellCall(prog, a, z int) bool {
	if a+3 != z || p.kind(a) != jsString || p.kind(a+1) != ',' || p.kind(a+2) != jsString {
		return false
	}
	name, flag := p.text(prog), p.text(a)
	switch fieldplan.ProgramClass(name) {
	case "shell":
		if string(flag) != "-c" {
			return false
		}
	case "windows":
		if !eqFoldASCII(flag, "/c") {
			return false
		}
	default:
		return false
	}
	return explicitShellBody(p.text(a + 2))
}

func explicitShellBody(b []byte) bool {
	b = trimScalar(b)
	if len(b) == 0 || len(b) > 256 {
		return false
	}
	if fieldplan.TokenUnit(b).HasAny(fieldplan.UnitOperation) || completeLaunchBytes(b) || transferReceiver(b) {
		return true
	}
	first, second, ok := takeOperand(b, ';')
	if !ok || !fieldplan.TokenUnit(trimScalar(second)).HasAny(fieldplan.UnitOperation) {
		return false
	}
	name, arg := programWord(trimScalar(first))
	return fieldplan.TokenUnit(trimScalar(first)).HasAny(fieldplan.UnitOperation) || string(name) == "echo" && (len(arg) == 0 || fieldplan.TokenUnit(arg).HasAny(fieldplan.UnitNativeName))
}
