package secvec

import (
	"net/netip"

	"github.com/yaklang/secvec/internal/fieldplan"
)

// A service directive contributes a typed address operand. Only consider
// a second statement after that operand, never text inside a quoted
// value, comment, or the next line. The transfer must reach a consumer.
func directiveTransfer(line []byte) bool {
	if len(line) < 20 || len(line) > 1024 {
		return false
	}
	key, args := programWord(line)
	switch {
	case eqFoldASCII(key, "proxy_pass"):
	case eqFoldASCII(key, "require"):
		var what []byte
		what, args = programWord(args)
		if !eqFoldASCII(what, "ip") {
			return false
		}
	case eqFoldASCII(key, "allow"), eqFoldASCII(key, "deny"):
	default:
		return false
	}
	head, tail, ok := takeOperand(args, ';')
	if !ok {
		return false
	}
	head = trimScalar(head)
	if eqFoldASCII(key, "proxy_pass") {
		if !browserAuthority(head) || !unbrokenTransfer(head) {
			return false
		}
	} else if _, err := netip.ParseAddr(string(head)); err != nil {
		return false
	}
	v := trimScalar(withoutTerminator(trimScalar(tail)))
	for _, c := range v {
		if c == '#' || c == '"' || c == '\'' || c == 0x60 || c == '\\' {
			return false
		}
	}
	// A second complete directive keyword may precede the transfer.
	if word, rest, split := takeOperand(v, ';'); split && fieldplan.TokenUnit(trimScalar(word)).HasAny(fieldplan.UnitNativeName) {
		v = trimScalar(rest)
	}
	tool, _ := programWord(v)
	return fieldplan.ProgramClass(tool) == "transfer" && (transferReceiver(v) || completeLaunchBytes(v))
}

// Only an operation in command position can change the execution mode
// of an interpreter. Permission labels, ordinary executables, and
// references to interpreters in option values are insufficient.
func privilegedMutation(line []byte) bool {
	op, rest := programWord(line)
	if string(programBase(op)) == "sudo" {
		op, rest = programWord(rest)
	}
	switch string(programBase(op)) {
	case "chmod":
		mode, rest := programWord(rest)
		switch string(mode) {
		case "+s", "u+s", "ug+s", "4755", "04755":
		default:
			return false
		}
		file, after := programWord(rest)
		return fieldplan.TokenUnit(file).HasAny(fieldplan.UnitFile) && fieldplan.ProgramClass(file) == "shell" && string(programBase(file)) != "su" &&
			(len(after) == 0 || len(after) > 3 && operandStarts(after, "&& ") && len(trimScalar(after[3:])) != 0)
	case "rm":
		flag, target := programWord(rest)
		return (string(flag) == "-rf" || string(flag) == "-fr" || string(flag) == "-Rf" || string(flag) == "-fR") &&
			(string(target) == "/" || string(target) == "/*")
	}
	return false
}
