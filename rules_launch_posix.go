package secvec

import "bytes"

func stagedFile(w []byte) bool {
	return commandFile(w) && (bytes.HasPrefix(w, []byte("/tmp/")) || bytes.HasPrefix(w, []byte("/var/tmp/")) ||
		bytes.HasPrefix(w, []byte("/dev/shm/"))) && w[len(w)-1] != '/'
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
	if bytes.HasPrefix(w, []byte("/usr/bin/")) {
		w = w[9:]
	} else if bytes.HasPrefix(w, []byte("/bin/")) {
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
		k, v, ok := bytes.Cut(w, []byte("="))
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
			dir, _, _ := bytes.Cut(v, []byte(":"))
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
			opt, arg, ok := bytes.Cut(v, []byte("="))
			if !ok || len(arg) == 0 {
				continue
			}
			if a.name == "tar" {
				switch string(opt) {
				case "--checkpoint-action":
					if !bytes.HasPrefix(arg, []byte("exec=")) {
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
					name, value, ok := bytes.Cut(arg, []byte("="))
					if !ok || !eqFoldASCII(name, "core.sshCommand") {
						continue
					}
					arg = value
				case "--upload-pack", "--receive-pack":
				default:
					continue
				}
			}
			if shellOperation(arg) || stagedFile(arg) {
				return true
			}
		}
	case "find":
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
		if !bytes.HasPrefix(body, []byte("BEGIN")) {
			return false
		}
		body = trimScalar(body[5:])
		if len(body) < 3 || body[0] != '{' || body[len(body)-1] != '}' {
			return false
		}
		body = trimScalar(bytes.TrimSuffix(trimScalar(body[1:len(body)-1]), []byte(";")))
		return bytes.HasPrefix(body, []byte("system(")) && len(body) > 8 && body[len(body)-1] == ')' && shellOperation(unquoteOperand(trimScalar(body[7:len(body)-1])))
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
		key, v, ok := bytes.Cut(last, []byte(":"))
		if !ok || len(key) == 0 {
			return false
		}
		if path, cmd, ok := bytes.Cut(v, []byte(";")); ok && stagedFile(path) && shellOperation(trimScalar(cmd)) {
			return true
		}
		if _, op, ok := bytes.Cut(v, []byte("|")); ok {
			return redirectedCommand(op)
		}
	case "gs":
		if n < 2 || string(w[n-2]) != "-c" {
			return false
		}
		_, v, ok := bytes.Cut(last, []byte("(|"))
		cmd, _, closed := bytes.Cut(v, []byte(")"))
		return ok && closed && redirectedCommand(cmd)
	}
	return false
}

func unquoteOperand(w []byte) []byte {
	if len(w) >= 2 && (w[0] == '\'' || w[0] == '"') && w[len(w)-1] == w[0] {
		return w[1 : len(w)-1]
	}
	return w
}

func redirectedCommand(w []byte) bool {
	prog, file, ok := bytes.Cut(w, []byte(">"))
	return ok && shellOperation(trimScalar(prog)) && stagedFile(trimScalar(file))
}

func tclCommand(w []byte) bool {
	verb, rest, ok := bytes.Cut(w, []byte(" "))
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
	if bytes.HasPrefix(b, []byte("<<<")) {
		arg := unquoteOperand(trimScalar(b[3:]))
		if s.args.name == "tcl" {
			return tclCommand(arg)
		}
		return s.args.name != "cat" && shellOperation(arg)
	}
	if !bytes.HasPrefix(b, []byte("<(")) {
		return false
	}
	v, tail, ok := bytes.Cut(b[2:], []byte(")"))
	if !ok || len(tail) != 0 && (s.args.name != "ffmpeg" || !nativeName(trimScalar(tail))) {
		return false
	}
	v = trimScalar(v)
	if shellOperation(v) {
		return true
	}
	prog, rest, ok := bytes.Cut(v, []byte(" "))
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
			if role, cmd, ok := bytes.Cut(rest, []byte(" ")); ok && nativeName(role) {
				rest = trimScalar(cmd)
			}
		}
		return shellOperation(unquoteOperand(rest))
	}
	if launchExecutable(prog) != "transfer" || s.phase != launchInput || s.args.name == "cat" {
		return false
	}
	for len(rest) > 0 && rest[0] == '-' {
		_, rest, ok = bytes.Cut(rest, []byte(" "))
		if !ok {
			return false
		}
		rest = trimScalar(rest)
	}
	return bytes.IndexAny(rest, " \t;|") < 0 && (sliceHasPrefixASCII(rest, "https://") || sliceHasPrefixASCII(rest, "http://"))
}
