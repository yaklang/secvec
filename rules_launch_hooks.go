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
		if len(tail) == 3 && (!fileType(tail[2], ".tar", ".tar.gz", ".tgz") || !nativeName(tail[2]) && !commandFile(tail[2])) {
			return false
		}
		flag, op = tail[0], tail[1]
	}
	return (string(flag) == "-c" || string(flag) == "-lc") && shellOperation(unquoteOperand(op))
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
	return shellOptionCommand(op, nil) || shellOperation(op) || stagedFile(op)
}

func zipTestCommand(w [][]byte) bool {
	if len(w) < 4 || !fileType(w[len(w)-1], ".zip") || !nativeName(w[len(w)-1]) && !commandFile(w[len(w)-1]) {
		return false
	}
	var test, hook bool
	for i := 0; i < len(w)-1; i++ {
		switch string(w[i]) {
		case "-T", "--test":
			if test {
				return false
			}
			test = true
		case "-TT", "--unzip-command":
			i++
			if hook || i >= len(w)-1 || !shellOperation(w[i]) && !shellOptionCommand(w[i], nil) && !stagedFile(w[i]) {
				return false
			}
			hook = true
		default:
			return false
		}
	}
	return test && hook
}

func mailLogCommand(w [][]byte) bool {
	if len(w) < 4 || len(w) > 5 {
		return false
	}
	file := w[0]
	if !operandStarts(file, "-X") {
		return false
	}
	file = file[2:]
	w = w[1:]
	if len(file) == 0 {
		file, w = w[0], w[1:]
	}
	if len(w) != 3 || string(w[0]) != "-t" || string(w[1]) != "<" || !stagedFile(file) {
		return false
	}
	return fileType(w[2], ".eml", ".msg") && (nativeName(w[2]) || commandFile(w[2]))
}
