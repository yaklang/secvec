package secvec

// Versioned interpreter names must end at a component boundary. Reject
// arbitrary suffixes and empty components. Only the family name is
// retained for the subsequent option and receiver checks.
func versionedProgram(w []byte, name string) bool {
	if len(w) < len(name) || string(w[:len(name)]) != name {
		return false
	}
	v := w[len(name):]
	if len(v) == 0 {
		return true
	}
	dots, digits := 0, 0
	for _, c := range v {
		switch {
		case jsonDigit(c) && digits < 3:
			digits++
		case c == '.' && digits > 0 && dots < 2:
			dots++
			digits = 0
		default:
			return false
		}
	}
	return digits != 0
}

func (s *launchState) shellOption(w []byte) bool {
	switch string(w) {
	case "--login", "--norc", "--noprofile", "--restricted", "--posix":
		return true
	case "-o", "-O", "+o", "+O":
		s.phase = launchOptionValue
		return true
	}
	if len(w) < 2 || len(w) > 12 || w[0] != '-' {
		return false
	}
	for i := 1; i < len(w); i++ {
		switch w[i] {
		case 's', 'e', 'i', 'l', 'x', 'u', 'r', 'f', 'a', 'm', 'p', 'v':
		case 'c':
			if i+1 != len(w) {
				return false
			}
			s.phase = launchOperand
		default:
			return false
		}
	}
	return true
}

func shellSetting(w []byte) bool {
	switch string(w) {
	case "extglob", "globstar", "nullglob", "errexit", "noglob", "nounset", "pipefail", "posix", "xtrace":
		return true
	}
	return false
}

// One bounded command string, optionally quoted by the launcher. Require
// a known program and the exact shape of its arguments. An arbitrary
// word following -c or an additional free operand is insufficient.
func shellOperation(w []byte) bool {
	if len(w) > 128 {
		return false
	}
	var words [3][]byte
	n := 0
	for len(w) > 0 {
		if w[0] == ' ' || w[0] == '\t' {
			w = w[1:]
			continue
		}
		if n == len(words) {
			return false
		}
		i := 0
		for i < len(w) && w[i] != ' ' && w[i] != '\t' {
			i++
		}
		words[n] = w[:i]
		n++
		w = w[i:]
	}
	if n == 0 {
		return false
	}
	name := words[0]
	if len(name) > 9 && string(name[:9]) == "/usr/bin/" {
		name = name[9:]
	} else if len(name) > 5 && string(name[:5]) == "/bin/" {
		name = name[5:]
	}
	switch string(name) {
	case "id", "whoami", "hostname", "pwd", "groups", "env":
		return n == 1
	case "uname":
		return n == 1 || n == 2 && len(words[1]) == 2 && words[1][0] == '-' && isASCIIAlphaByte(words[1][1])
	case "printenv":
		if n == 1 {
			return true
		}
		if n != 2 || !isASCIIAlphaByte(words[1][0]) {
			return false
		}
		for _, c := range words[1] {
			if !sqlNameByte(c) {
				return false
			}
		}
		return true
	case "ls":
		i := 1
		if i < n && words[i][0] == '-' {
			if len(words[i]) < 2 {
				return false
			}
			for _, c := range words[i][1:] {
				if !isASCIIAlphaByte(c) {
					return false
				}
			}
			i++
		}
		if i == n {
			return true
		}
		return i+1 == n && commandFile(words[i])
	}
	return false
}

func commandFile(w []byte) bool {
	if len(w) == 0 || w[0] != '/' {
		return false
	}
	for _, c := range w {
		if !sqlNameByte(c) && c != '/' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

// These commands may consume options and a path. Preserve the bounds
// of their operand list. A quoted command cannot absorb more words.
func (s *launchState) shellHead(w []byte, quoted bool) {
	s.phase, s.role = launchDone, launchCommand
	if !quoted && (string(w) == "ls" || string(w) == "uname" || string(w) == "printenv") {
		s.phase, s.output = launchShellTail, uint16(s.start)
	}
}
