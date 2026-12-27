package secvec

import (
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Consume one option value in the current command. A quoted option
// owns its spaces. An unterminated option cannot absorb the next word.
func optionValue(b []byte) (value, rest []byte) {
	if len(b) < 2 || b[0] != '\'' && b[0] != '"' {
		return programWord(b)
	}
	value, rest, ok := takeOperand(b[1:], b[0])
	if !ok || len(rest) != 0 && rest[0] != ' ' && rest[0] != '\t' {
		return nil, nil
	}
	return value, trimScalar(rest)
}

// At a value boundary some service interfaces accept a list of options
// independently of the utility name. A flag alone is never executable.
func executionOption(b []byte) bool {
	first, rest := programWord(b)
	switch {
	case operandStarts(first, "-o"):
		if (string(first) == "-oX" || string(first) == "-oN" || string(first) == "-oG") && len(rest) > 0 {
			file, target := programWord(rest)
			if fieldplan.TokenUnit(file).HasAny(fieldplan.UnitStage) && unbrokenTransfer(target) && (sliceHasPrefixASCII(target, "http://") || sliceHasPrefixASCII(target, "https://")) {
				return true
			}
		}
		return proxyOption(b, false)
	case eqFoldASCII(first, "-tt") || string(first) == "--unzip-command":
		op, file := optionValue(rest)
		return fileType(file, ".zip") && (fieldplan.TokenUnit(file).HasAny(fieldplan.UnitNativeName | fieldplan.UnitFile)) && optionOperation(op)
	case string(first) == "-c":
		if len(rest) >= 4 && (rest[0] == '"' || rest[0] == '\'') {
			op, after := optionValue(rest)
			if len(after) == 0 && len(op) >= 2 && fieldplan.TokenUnit(trimScalar(op)).HasAny(fieldplan.UnitOperation) {
				return true
			}
		}
		key, val, ok := takeOperand(rest, '=')
		if !ok || !eqFoldASCII(key, "core.sshCommand") {
			return false
		}
		op, after := optionValue(val)
		verb, target := programWord(after)
		return optionOperation(op) && (string(verb) == "clone" || string(verb) == "fetch" || string(verb) == "pull") &&
			len(target) > 0 && unbrokenTransfer(target) && (sliceHasPrefixASCII(target, "ssh://") && len(target) > 6 ||
			browserAuthority(target) || remoteFile(target, ".git"))
	case operandStarts(first, "--checkpoint="):
		if !fieldplan.TokenUnit(first[len("--checkpoint="):]).HasAny(fieldplan.UnitDecimal) {
			return false
		}
		b = rest
	}
	const checkpoint = "--checkpoint-action=exec="
	if !operandStarts(b, checkpoint) {
		return false
	}
	op, arg := optionValue(b[len(checkpoint):])
	if optionOperation(op) {
		return len(arg) == 0 || fieldplan.TokenUnit(arg).HasAny(fieldplan.UnitNativeName)
	}
	return fieldplan.ProgramClass(op) == "shell" && (completeLaunchBytes(b[len(checkpoint):]) ||
		fileType(arg, ".sh") && (fieldplan.TokenUnit(arg).HasAny(fieldplan.UnitNativeName|fieldplan.UnitFile)))
}

func optionOperation(op []byte) bool {
	return fieldplan.TokenUnit(op).HasAny(fieldplan.UnitOperation) || stagedMutation(op) || completeLaunchBytes(op)
}

// Wrappers must consume their own flags and mandatory operands before
// passing an invocation to the existing launcher. No recursive peel.
func commandWrapper(b []byte) bool {
	prog, args := programWord(b)
	arg, rest := programWord(args)
	switch string(programBase(prog)) {
	case "nice":
		if string(arg) != "-n" {
			return false
		}
		n, op := programWord(rest)
		return fieldplan.TokenUnit(n).HasAny(fieldplan.UnitDecimal) && optionOperation(op)
	case "stdbuf":
		return len(arg) == 3 && arg[0] == '-' && (arg[1] == 'o' || arg[1] == 'i' || arg[1] == 'e') &&
			(arg[2] == 'L' || arg[2] == '0') && optionOperation(rest)
	case "flock":
		return fieldplan.TokenUnit(arg).HasAny(fieldplan.UnitFile) && optionOperation(rest)
	case "make":
		return (string(arg) == "-f" || string(arg) == "--file") && fieldplan.TokenUnit(rest).HasAny(fieldplan.UnitStage)
	case "script":
		op, out := optionValue(rest)
		return (string(arg) == "-c" || string(arg) == "--command") && optionOperation(op) && fieldplan.TokenUnit(out).HasAny(fieldplan.UnitFile)
	case "ssh":
		return proxyOption(args, true)
	case "parallel":
		op, operands := optionValue(args)
		marker, _ := programWord(operands)
		return string(marker) == ":::" && optionOperation(op)
	case "nohup":
		return len(args) > 1 && args[len(args)-1] == '&' && optionOperation(trimScalar(args[:len(args)-1]))
	}
	key, value, assigned := takeOperand(prog, '=')
	return assigned && (string(key) == "BASH_ENV" || string(key) == "ENV") && fieldplan.TokenUnit(value).HasAny(fieldplan.UnitStage) &&
		fieldplan.ProgramClass(arg) == "shell" && completeLaunchBytes(args)
}

// A proxy option owns exactly one command. A full client invocation
// also needs a target, which may contain a user and a literal address.
func proxyOption(args []byte, client bool) bool {
	if !operandStarts(args, "-o") {
		return false
	}
	key, val, ok := takeOperand(trimScalar(args[2:]), '=')
	if !ok || !eqFoldASCII(key, "proxycommand") {
		return false
	}
	op, target := optionValue(val)
	if !client && len(target) == 0 {
		return optionOperation(op)
	}
	if user, host, split := takeOperand(target, '@'); split {
		if !fieldplan.TokenUnit(user).HasAny(fieldplan.UnitNativeName) {
			return false
		}
		target = host
	}
	if !fieldplan.TokenUnit(target).HasAny(fieldplan.UnitNativeName) && !connectionHost(target) {
		return false
	}
	if optionOperation(op) {
		return true
	}
	tool, rest := programWord(op)
	switch string(programBase(tool)) {
	case "nc", "ncat", "netcat":
		host, rest := programWord(rest)
		port, rest := programWord(rest)
		flag, receiver := programWord(rest)
		return connectionHost(host) && connectionPort(port) && (string(flag) == "-e" || string(flag) == "--exec") &&
			fieldplan.ProgramClass(receiver) == "shell"
	}
	return false
}
