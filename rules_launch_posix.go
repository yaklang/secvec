package secvec

func stagedFile(w []byte) bool {
	return commandFile(w) && (operandStarts(w, "/tmp/") || operandStarts(w, "/var/tmp/") ||
		operandStarts(w, "/dev/shm/")) && w[len(w)-1] != '/'
}

// The search track folds case. An environment variable must still
// have its original case-sensitive spelling in this argument, allowing
// one percent escape per byte. Never promote a lower-case setting.
func originalSetting(b []byte) bool {
	for i := 0; i <= 24 && len(b) > 0; i++ {
		c := b[0]
		b = b[1:]
		if c == '%' {
			if len(b) < 2 {
				return false
			}
			hi, x := hexNibble(b[0])
			lo, y := hexNibble(b[1])
			if !x || !y {
				return false
			}
			c = hi<<4 | lo
			b = b[2:]
		}
		if c == '=' {
			return i > 0
		}
		if c != '_' && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return false
}

func (s *launchState) beginTool(w []byte) bool {
	if operandStarts(w, "/usr/bin/") {
		w = w[9:]
	} else if operandStarts(w, "/bin/") {
		w = w[5:]
	}
	var name string
	switch string(w) {
	case "tar":
		name = "tar"
	case "git":
		name = "git"
	case "find":
		name = "find"
	case "cat":
		name = "cat"
	case "ps", "ls":
		if w[0] == 'p' {
			name = "ps"
		} else {
			name = "ls"
		}
	case "tee":
		name = "tee"
	case "ffmpeg":
		name = "ffmpeg"
	case "sed":
		name = "sed"
	case "awk", "gawk":
		name = "awk"
	case "convert", "magick":
		name = "image"
	case "gs":
		name = "gs"
	case "expect":
		name = "expect"
	case "tclsh":
		name = "tcl"
	default:
		k, v, ok := takeOperand(w, '=')
		if !ok {
			return false
		}
		switch {
		case eqFoldASCII(k, "LD_PRELOAD"), eqFoldASCII(k, "DYLD_INSERT_LIBRARIES"):
			if !stagedFile(v) || !fileType(v, ".so", ".dylib") {
				return false
			}
			name = "loader"
		case eqFoldASCII(k, "PATH"), eqFoldASCII(k, "PYTHONPATH"), eqFoldASCII(k, "LD_LIBRARY_PATH"), eqFoldASCII(k, "DYLD_LIBRARY_PATH"):
			dir, _, _ := takeOperand(v, ':')
			if !stagedFile(dir) && string(dir) != "/tmp" && string(dir) != "/var/tmp" {
				return false
			}
			if eqFoldASCII(k, "PYTHONPATH") {
				name = "python_path"
			} else {
				name = "loader"
			}
		default:
			return false
		}
	}
	s.args.name, s.args.posix = name, true
	s.phase, s.role = launchArguments, launchCommand
	return true
}

func (a *launchArgs) posixAction(w [][]byte) bool {
	if len(w) == 0 {
		return false
	}
	n := len(w)
	last := w[n-1]
	switch a.name {
	case "ps":
		return n == 1 && (string(last) == "aux" || string(last) == "-ef" || string(last) == "-aux" || string(last) == "-elf")
	case "ls":
		if n != 2 || string(w[0]) != "-al" && string(w[0]) != "-la" && string(w[0]) != "-alh" && string(w[0]) != "-lah" {
			return false
		}
		switch string(last) {
		case "/", "~", "/tmp", "/root", "/etc", "/var/tmp", "/dev/shm", "~/.ssh":
			return true
		}
		return false
	case "cat":
		return n == 1 && accessFile(last)
	case "loader":
		return n == 1 && shellOperation(w[0])
	case "python_path":
		return n == 2 && launchExecutable(w[0]) == "python" && fileType(last, ".py")
	case "expect":
		return n == 2 && string(w[0]) == "-c" && tclCommand(last)
	case "tar", "git":
		for i, v := range w {
			if string(v) == "--" {
				return false
			}
			opt, arg, ok := takeOperand(v, '=')
			if !ok || len(arg) == 0 {
				continue
			}
			if a.name == "tar" {
				switch string(opt) {
				case "--checkpoint-action":
					if !operandStarts(arg, "exec=") {
						continue
					}
					arg = arg[5:]
				case "--to-command", "--use-compress-program", "--rsh-command":
				default:
					continue
				}
			} else {
				switch string(opt) {
				case "--exec-path":
					return i+1 < n && stagedFile(arg) && nativeName(w[i+1])
				case "--config":
					name, value, ok := takeOperand(arg, '=')
					if !ok || !eqFoldASCII(name, "core.sshCommand") {
						continue
					}
					arg = value
				case "--upload-pack", "--receive-pack":
				default:
					continue
				}
			}
			arg = unquoteOperand(arg)
			if shellOperation(arg) || stagedFile(arg) || stagedMutation(arg) {
				return true
			}
		}
	case "find":
		if n == 3 && commandFile(w[0]) && (string(w[1]) == "-name" || string(w[1]) == "-iname") {
			return accessFile(last)
		}
		if string(last) != "+" && string(last) != ";" {
			return false
		}
		for i, t := range w[:n-1] {
			if string(t) == "--" {
				return false
			}
			if (string(t) == "-exec" || string(t) == "-execdir") && i+2 < n && shellOperation(w[i+1]) {
				return i+3 == n || i+4 == n && string(w[i+2]) == "{}"
			}
		}
	case "awk":
		body := w[0]
		if !operandStarts(body, "BEGIN") {
			return false
		}
		body = trimScalar(body[5:])
		if len(body) < 3 || body[0] != '{' || body[len(body)-1] != '}' {
			return false
		}
		body = trimScalar(withoutTerminator(trimScalar(body[1 : len(body)-1])))
		return operandStarts(body, "system(") && len(body) > 8 && body[len(body)-1] == ')' && shellOperation(unquoteOperand(trimScalar(body[7:len(body)-1])))
	case "sed":
		if n < 2 || n > 3 || n == 3 && string(w[0]) != "-n" {
			return false
		}
		p := w[n-2]
		for len(p) > 0 && jsonDigit(p[0]) {
			p = p[1:]
		}
		return len(p) > 2 && p[0] == 'e' && trimWSLUT[p[1]] && shellOperation(trimScalar(p[2:]))
	case "image":
		if n < 2 {
			return false
		}
		key, v, ok := takeOperand(last, ':')
		if !ok || len(key) == 0 {
			return false
		}
		if path, cmd, ok := takeOperand(v, ';'); ok && stagedFile(path) && shellOperation(trimScalar(cmd)) {
			return true
		}
		if _, op, ok := takeOperand(v, '|'); ok {
			return redirectedCommand(op)
		}
	case "gs":
		if n < 2 || string(w[n-2]) != "-c" {
			return false
		}
		_, v, ok := takeOperand(last, '(')
		if !ok || len(v) == 0 || v[0] != '|' {
			return false
		}
		v = v[1:]
		cmd, _, closed := takeOperand(v, ')')
		return closed && redirectedCommand(cmd)
	}
	return false
}

func unbrokenTransfer(w []byte) bool {
	for _, c := range w {
		if launchSeparator(c) {
			return false
		}
	}
	return true
}

func unquoteOperand(w []byte) []byte {
	if len(w) >= 2 && (w[0] == '\'' || w[0] == '"') && w[len(w)-1] == w[0] {
		return w[1 : len(w)-1]
	}
	return w
}

func redirectedCommand(w []byte) bool {
	prog, file, ok := takeOperand(w, '>')
	return ok && shellOperation(trimScalar(prog)) && stagedFile(trimScalar(file))
}

func tclCommand(w []byte) bool {
	verb, rest, ok := takeOperand(w, ' ')
	return ok && (string(verb) == "exec" || string(verb) == "spawn") && shellOperation(rest)
}

func (s *launchState) acceptInput(b []byte) bool {
	switch s.phase {
	case launchSource:
		return true
	case launchOption:
		return s.program == "shell"
	case launchArguments:
		a := &s.args
		switch a.name {
		case "cat", "tcl":
			return a.n == 0
		case "tee", "ffmpeg":
			if a.n == 0 {
				return false
			}
			prev := a.slots[a.n-1]
			p := b[prev.lo:prev.hi]
			return a.name == "tee" && stagedFile(p) || a.name == "ffmpeg" && string(p) == "-i"
		}
	}
	return false
}

// A here string provides an operand to this same program. A process
// substitution must contain a balanced command, with no free suffix.
func (s *launchState) inputTail(b []byte) bool {
	b = trimScalar(b)
	if operandStarts(b, "<<<") {
		arg := unquoteOperand(trimScalar(b[3:]))
		if s.args.name == "tcl" {
			return tclCommand(arg)
		}
		return s.args.name != "cat" && shellOperation(arg)
	}
	if !operandStarts(b, "<(") {
		return false
	}
	v, tail, ok := takeOperand(b[2:], ')')
	if !ok || len(tail) != 0 && (s.args.name != "ffmpeg" || !nativeName(trimScalar(tail))) {
		return false
	}
	v = trimScalar(v)
	if shellOperation(v) {
		return true
	}
	prog, rest, ok := takeOperand(v, ' ')
	if !ok {
		return false
	}
	rest = trimScalar(rest)
	if string(prog) == "echo" || string(prog) == "printf" {
		if s.args.name == "cat" {
			// This is a real process substitution, but its text is a
			// data operand. Never interpret the output as another program.
			return nativeName(unquoteOperand(rest))
		}
		if s.args.name == "ffmpeg" {
			if role, cmd, ok := takeOperand(rest, ' '); ok && nativeName(role) {
				rest = trimScalar(cmd)
			}
		}
		return shellOperation(unquoteOperand(rest))
	}
	if launchExecutable(prog) != "transfer" || s.phase != launchInput || s.args.name == "cat" {
		return false
	}
	for len(rest) > 0 && rest[0] == '-' {
		_, rest, ok = takeOperand(rest, ' ')
		if !ok {
			return false
		}
		rest = trimScalar(rest)
	}
	return unbrokenTransfer(rest) && (sliceHasPrefixASCII(rest, "https://") || sliceHasPrefixASCII(rest, "http://"))
}

// Limit direct file reads to explicit system secrets, environment files
// and staging areas. A filename in a listing is not a read operation.
func accessFile(w []byte) bool {
	if stagedFile(w) {
		return true
	}
	switch string(w) {
	case ".env", ".netrc", ".npmrc", ".git-credentials", ".bash_history", ".zsh_history",
		"/etc/passwd", "/etc/shadow", "/etc/group", "/proc/self/environ", "/proc/1/environ", "/proc/self/cmdline":
		return true
	}
	return commandFile(w) && (sliceHasSuffixASCII(w, "/.env") || sliceHasSuffixASCII(w, "/.ssh/id_rsa") ||
		sliceHasSuffixASCII(w, "/.ssh/id_ed25519") || sliceHasSuffixASCII(w, "/.aws/credentials") || sliceHasSuffixASCII(w, "/.git/config"))
}
