package secvec

import (
	"github.com/yaklang/secvec/internal/fieldplan"
)

// A program option may itself own a complete command. Keep a quoted
// value together. For a split value consume the option and its operand
// before allowing the outer tool to resume with an archive filename.
func shellOptionCommand(value []byte, tail [][]byte) bool {
	p, body := programWord(value)
	if fieldplan.ProgramClass(p) != "shell" || string(programBase(p)) == "su" {
		return false
	}
	var flag, op []byte
	if len(body) != 0 {
		flag, op = programWord(body)
	} else {
		if len(tail) < 2 || len(tail) > 3 {
			return false
		}
		if len(tail) == 3 && (!fileType(tail[2], ".tar", ".tar.gz", ".tgz") || !fieldplan.TokenUnit(tail[2]).HasAny(fieldplan.UnitNativeName|fieldplan.UnitFile)) {
			return false
		}
		flag, op = tail[0], tail[1]
	}
	return (string(flag) == "-c" || string(flag) == "-lc") && fieldplan.TokenUnit(unquoteOperand(op)).HasAny(fieldplan.UnitOperation)
}

func gitProgramSetting(arg []byte, words [][]byte) bool {
	if len(words) == 0 {
		return false
	}
	name, value, ok := takeOperand(arg, '=')
	if !ok {
		return false
	}
	switch {
	case eqFoldASCII(name, "core.sshCommand"):
		switch string(words[0]) {
		case "clone", "fetch", "push", "pull", "ls-remote":
			if len(words) < 2 || len(words) > 3 || !unbrokenTransfer(words[1]) {
				return false
			}
		default:
			return false
		}
	case eqFoldASCII(name, "core.pager"):
		switch string(words[0]) {
		case "log", "show", "diff", "branch", "help":
		default:
			return false
		}
	default:
		return false
	}
	for _, w := range words[1:] {
		if string(w) == "--" {
			return false
		}
	}
	op := unquoteOperand(value)
	return shellOptionCommand(op, nil) || fieldplan.TokenUnit(op).HasAny(fieldplan.UnitOperation|fieldplan.UnitStage)
}
