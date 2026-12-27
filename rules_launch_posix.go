package secvec

import (
	"github.com/yaklang/secvec/internal/fieldplan"
)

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
	case "zip":
		name = "zip"
	case "sendmail":
		name = "sendmail"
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
	case "soffice", "libreoffice":
		name = "office"
	case "gs":
		name = "gs"
	case "expect":
		name = "expect"
	case "tclsh":
		name = "tcl"
	default:
		return false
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
	case "curl_config":
		return streamConfiguration(w)
	case "office":
		return remoteDocumentConversion(w)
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
	case "loader", "shared_library", "python_path", "node_module", "ruby_module", "java_agent", "bash_startup", "git_ssh":
		return settingAction(a.name, w)
	case "expect":
		return n == 2 && string(w[0]) == "-c" && tclCommand(last)
	case "zip":
		return zipTestCommand(w)
	case "sendmail":
		return mailLogCommand(w)
	case "tar", "git":
		for i, v := range w {
			if string(v) == "--" {
				return false
			}
			if a.name == "git" && (string(v) == "-c" || string(v) == "--config") && i+2 < n {
				if gitProgramSetting(w[i+1], w[i+2:]) {
					return true
				}
				continue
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
					return i+1 < n && fieldplan.TokenUnit(arg).HasAny(fieldplan.UnitStage) && fieldplan.TokenUnit(w[i+1]).HasAny(fieldplan.UnitNativeName)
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
			if fieldplan.TokenUnit(arg).HasAny(fieldplan.UnitOperation|fieldplan.UnitStage) || stagedMutation(arg) || shellOptionCommand(arg, w[i+1:]) {
				return true
			}
		}
	case "find":
		if n == 3 && fieldplan.TokenUnit(w[0]).HasAny(fieldplan.UnitFile) && (string(w[1]) == "-name" || string(w[1]) == "-iname") {
			return accessFile(last)
		}
		if string(last) != "+" && string(last) != ";" {
			return false
		}
		for i, t := range w[:n-1] {
			if string(t) == "--" {
				return false
			}
			if (string(t) == "-exec" || string(t) == "-execdir") && i+2 < n && fieldplan.TokenUnit(w[i+1]).HasAny(fieldplan.UnitOperation) {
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
		return operandStarts(body, "system(") && len(body) > 8 && body[len(body)-1] == ')' && fieldplan.TokenUnit(unquoteOperand(trimScalar(body[7:len(body)-1]))).HasAny(fieldplan.UnitOperation)
	case "sed":
		if n < 2 || n > 3 || n == 3 && string(w[0]) != "-n" {
			return false
		}
		p := w[n-2]
		for len(p) > 0 && jsonDigit(p[0]) {
			p = p[1:]
		}
		return len(p) > 2 && p[0] == 'e' && trimWSLUT[p[1]] && fieldplan.TokenUnit(trimScalar(p[2:])).HasAny(fieldplan.UnitOperation)
	case "image":
		if n < 2 {
			return false
		}
		if remoteVectorConversion(w) {
			return true
		}
		key, v, ok := takeOperand(last, ':')
		if !ok || len(key) == 0 {
			return false
		}
		if path, cmd, ok := takeOperand(v, ';'); ok && fieldplan.TokenUnit(path).HasAny(fieldplan.UnitStage) && fieldplan.TokenUnit(trimScalar(cmd)).HasAny(fieldplan.UnitOperation) {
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
	return ok && fieldplan.TokenUnit(trimScalar(prog)).HasAny(fieldplan.UnitOperation) && fieldplan.TokenUnit(trimScalar(file)).HasAny(fieldplan.UnitStage)
}

func tclCommand(w []byte) bool {
	verb, rest, ok := takeOperand(w, ' ')
	return ok && (string(verb) == "exec" || string(verb) == "spawn") && fieldplan.TokenUnit(rest).HasAny(fieldplan.UnitOperation)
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
			return a.name == "tee" && fieldplan.TokenUnit(p).HasAny(fieldplan.UnitStage) || a.name == "ffmpeg" && string(p) == "-i"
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
		return s.args.name != "cat" && fieldplan.TokenUnit(arg).HasAny(fieldplan.UnitOperation)
	}
	if !operandStarts(b, "<(") {
		return false
	}
	v, tail, ok := takeOperand(b[2:], ')')
	if !ok || len(tail) != 0 && (s.args.name != "ffmpeg" || !fieldplan.TokenUnit(trimScalar(tail)).HasAny(fieldplan.UnitNativeName)) {
		return false
	}
	v = trimScalar(v)
	if fieldplan.TokenUnit(v).HasAny(fieldplan.UnitOperation) {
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
			return fieldplan.TokenUnit(unquoteOperand(rest)).HasAny(fieldplan.UnitNativeName)
		}
		if s.args.name == "ffmpeg" {
			if role, cmd, ok := takeOperand(rest, ' '); ok && fieldplan.TokenUnit(role).HasAny(fieldplan.UnitNativeName) {
				rest = trimScalar(cmd)
			}
		}
		return fieldplan.TokenUnit(unquoteOperand(rest)).HasAny(fieldplan.UnitOperation)
	}
	if fieldplan.ProgramClass(prog) != "transfer" || s.phase != launchInput {
		return false
	}
	for len(rest) > 0 && rest[0] == '-' {
		_, rest, ok = takeOperand(rest, ' ')
		if !ok {
			return false
		}
		rest = trimScalar(rest)
	}
	if s.args.name == "cat" {
		return unbrokenTransfer(rest) && remoteFile(rest, ".sh", ".bash", ".py", ".pl", ".rb", ".ps1")
	}
	return unbrokenTransfer(rest) && (sliceHasPrefixASCII(rest, "https://") || sliceHasPrefixASCII(rest, "http://"))
}

// Limit direct file reads to explicit system secrets, environment files
// and staging areas. A filename in a listing is not a read operation.
func accessFile(w []byte) bool {
	if fieldplan.TokenUnit(w).HasAny(fieldplan.UnitStage) {
		return true
	}
	switch string(w) {
	case ".env", ".netrc", ".npmrc", ".git-credentials", ".bash_history", ".zsh_history",
		"/etc/passwd", "/etc/shadow", "/etc/group", "/proc/self/environ", "/proc/1/environ", "/proc/self/cmdline":
		return true
	}
	return fieldplan.TokenUnit(w).HasAny(fieldplan.UnitFile) && (sliceHasSuffixASCII(w, "/.env") || sliceHasSuffixASCII(w, "/.ssh/id_rsa") ||
		sliceHasSuffixASCII(w, "/.ssh/id_ed25519") || sliceHasSuffixASCII(w, "/.aws/credentials") || sliceHasSuffixASCII(w, "/.git/config"))
}
