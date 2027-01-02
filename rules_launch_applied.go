package secvec

import (
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The caller has consumed an execution boundary. None of these
// productions can borrow an argument from another field or line.
func appliedOperation(b []byte) bool {
	return completeLaunchBytes(b) || splitProgram(b) || stagedMutation(b) || redirectedCommand(b) ||
		commandWrapper(b) || pingProbeOperation(b) || braceCommaTransfer(b)
}

func pingProbeOperation(b []byte) bool {
	name, rest := programWord(b)
	return eqFoldASCII(name, "ping") && len(rest) > 0 && networkOperand("ping", rest)
}

func braceCommaTransfer(b []byte) bool {
	if operandStarts(b, "${") && b[len(b)-1] == '}' {
		b = b[2 : len(b)-1]
	} else if len(b) > 4 && b[0] == '{' && b[len(b)-1] == '}' {
		b = b[1 : len(b)-1]
	} else {
		return false
	}
	prog, rest, ok := takeOperand(b, ',')
	if !ok || fieldplan.ProgramClass(prog) != "transfer" {
		return false
	}
	last := rest
	for {
		item, more, has := takeOperand(last, ',')
		if !has {
			return unbrokenTransfer(last) && browserAuthority(last)
		}
		if len(item) == 0 || !unbrokenTransfer(item) {
			return false
		}
		last = more
	}
}

func substitutedOperation(b []byte) bool {
	return fieldplan.TokenUnit(b).HasAny(fieldplan.UnitOperation) || appliedOperation(b)
}

// In a command position require a complete operation on a staging path.
// A filename, file tool or path in isolation has no such meaning.
func stagedMutation(b []byte) bool {
	prog, args := programWord(b)
	switch string(programBase(prog)) {
	case "mv", "cp":
		from, to := programWord(args)
		left, right := fieldplan.TokenUnit(from), fieldplan.TokenUnit(to)
		return (left & right).HasAny(fieldplan.UnitFile) && (left | right).HasAny(fieldplan.UnitStage)
	case "touch", "mkdir", "rmdir", "rm":
		if len(args) > 0 && args[0] == '-' {
			flag, rest := programWord(args)
			if len(flag) < 2 || len(flag) > 6 {
				return false
			}
			for _, c := range flag[1:] {
				if !isASCIIAlphaByte(c) {
					return false
				}
			}
			args = rest
		}
		return fieldplan.TokenUnit(args).HasAny(fieldplan.UnitStage)
	case "dd":
		input, output := false, false
		for len(args) > 0 {
			field, rest := programWord(args)
			key, value, ok := takeOperand(field, '=')
			if !ok || len(value) == 0 {
				return false
			}
			switch string(key) {
			case "if":
				if input || !fieldplan.TokenUnit(value).HasAny(fieldplan.UnitFile) {
					return false
				}
				input = true
			case "of":
				if output || !fieldplan.TokenUnit(value).HasAny(fieldplan.UnitStage) {
					return false
				}
				output = true
			case "bs", "count", "ibs", "obs":
				if !fieldplan.TokenUnit(value).HasAny(fieldplan.UnitDecimal) && !(isASCIIAlphaByte(value[len(value)-1]) && fieldplan.TokenUnit(value[:len(value)-1]).HasAny(fieldplan.UnitDecimal)) {
					return false
				}
			default:
				return false
			}
			args = rest
		}
		return input && output
	}
	return false
}
