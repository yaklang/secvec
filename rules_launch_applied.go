package secvec

// The caller has consumed an execution boundary. None of these
// productions can borrow an argument from another field or line.
func appliedOperation(b []byte) bool {
	return completeLaunchBytes(b) || splitProgram(b) || stagedMutation(b) || redirectedCommand(b) || commandWrapper(b)
}

func substitutedOperation(b []byte) bool {
	return shellOperation(b) || appliedOperation(b)
}

// In a command position require a complete operation on a staging path.
// A filename, file tool or path in isolation has no such meaning.
func stagedMutation(b []byte) bool {
	prog, args := programWord(b)
	switch string(programBase(prog)) {
	case "mv", "cp":
		from, to := programWord(args)
		return commandFile(from) && commandFile(to) && (stagedFile(from) || stagedFile(to))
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
		return stagedFile(args)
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
				if input || !commandFile(value) {
					return false
				}
				input = true
			case "of":
				if output || !stagedFile(value) {
					return false
				}
				output = true
			case "bs", "count", "ibs", "obs":
				if !decimalWord(value) && !(isASCIIAlphaByte(value[len(value)-1]) && decimalWord(value[:len(value)-1])) {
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
