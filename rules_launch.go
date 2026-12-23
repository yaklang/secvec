package secvec

import "github.com/yaklang/minirehs/ragel"

// A prefix only wakes the reducer. Each track must finish the entire
// invocation by itself. No joining words across fields or decode layers.
func (m *docContextModule) scalarLaunches(b *ragel.Builder) {
	result := b.Reg("scalar_launch")
	m.spec.regs.scalarLaunch = result
	id := b.RegisterTrackState("scalar_launch", false, func() ragel.TrackState {
		return &launchState{result: result}
	})
	b.OnPrefix(ragel.PrefixSOI, true, func(c *ragel.ActionCtx) { c.EnterSubMachine(id) },
		"/bin/", "/usr/bin/", "busybox", "timeout", "env", "sh", "ash", "bash", "dash", "ksh", "zsh",
		"cmd", "curl", "wget", "python", "php", "perl", "node", "ruby", "lua")
}

const (
	launchPipeline int32 = iota + 1
	launchCommand
	launchProcess
)

type launchPhase uint8

const (
	launchProgram launchPhase = iota
	launchDuration
	launchTransfer
	launchPipe
	launchReceiver
	launchStdin
	launchOption
	launchOperand
	launchNet
	launchDone
)

type launchState struct {
	result  ragel.RegID
	start   int
	phase   launchPhase
	program string
	role    int32
	quote   byte
	wrapped bool
	closed  bool
	script  inlineCall
}

func (s *launchState) Reset() { *s = launchState{result: s.result} }

func (s *launchState) Step(c *ragel.ActionCtx, ch byte) bool {
	i := c.MatchStart()
	if i >= 512 || ch < 32 && ch != '\t' || ch >= 127 {
		return false
	}
	if s.quote != 0 {
		if ch == s.quote {
			s.quote, s.closed = 0, true
			return true
		}
		if s.phase == launchTransfer && (ch == ' ' || ch == '\t' || ch == '|') {
			return false
		}
		if s.phase == launchOperand && s.program != "shell" && s.program != "windows" {
			return s.script.step(s.program, c.TrackBytes(), i, ch)
		}
		return true
	}
	if s.closed && ch != ' ' && ch != '\t' && ch != '|' {
		return false
	}
	switch ch {
	case '\'', '"':
		if i != s.start {
			return false
		}
		s.quote = ch
	case ' ', '\t', '|':
		if i > s.start && !s.word(c.TrackBytes()[s.start:i]) {
			return false
		}
		s.start, s.closed = i+1, false
		if ch == '|' {
			if s.phase != launchPipe {
				return false
			}
			s.phase = launchReceiver
		}
	case ';', '#', '&', '\\', '`':
		return false
	default:
		// Validate option alphabets as the scanner advances. A completed
		// option has to be followed by a separator, never another letter.
		switch s.phase {
		case launchDuration:
			return jsonDigit(ch)
		case launchTransfer:
			if c.TrackBytes()[s.start] == '-' {
				return isASCIIAlphaByte(ch) || ch == '-'
			}
		case launchOption:
			if s.program == "shell" && i > s.start {
				if c.TrackBytes()[i-1] == 'c' {
					return false
				}
				return ch == 'e' || ch == 'i' || ch == 'l' || ch == 'x' || ch == 'c'
			}
		}
	}
	return true
}

func (s *launchState) OnEOF(c *ragel.ActionCtx) {
	b := c.TrackBytes()
	if len(b) > 512 || s.quote != 0 || s.start >= len(b) || !s.word(b[s.start:]) {
		return
	}
	if s.phase == launchDone || s.phase == launchStdin {
		c.SetReg(s.result, s.role)
	}
}

func launchExecutable(b []byte) string {
	if len(b) >= 9 && string(b[:9]) == "/usr/bin/" {
		b = b[len("/usr/bin/"):]
	} else if len(b) >= 5 && string(b[:5]) == "/bin/" {
		b = b[5:]
	}
	switch string(b) {
	case "sh", "ash", "bash", "dash", "ksh", "zsh":
		return "shell"
	case "python", "python2", "python3":
		return "python"
	case "perl", "perl5":
		return "perl"
	case "php":
		return "php"
	case "ruby":
		return "ruby"
	case "node":
		return "node"
	case "lua":
		return "lua"
	case "curl", "wget":
		return "transfer"
	}
	if eqFoldASCII(b, "cmd") || eqFoldASCII(b, "cmd.exe") {
		return "windows"
	}
	return ""
}

func (s *launchState) word(w []byte) bool {
	quoted := w[0] == '\'' || w[0] == '"'
	if quoted {
		if len(w) < 3 || w[len(w)-1] != w[0] || s.phase != launchOperand && s.phase != launchTransfer {
			return false
		}
		w = w[1 : len(w)-1]
	}
	switch s.phase {
	case launchProgram:
		if !s.wrapped {
			switch string(w) {
			case "busybox", "env", "timeout":
				s.wrapped = true
				if string(w) == "timeout" {
					s.phase = launchDuration
				}
				return true
			}
		}
		s.program = launchExecutable(w)
		s.phase = launchOption
		if s.program == "transfer" {
			s.phase = launchTransfer
		}
		return s.program != ""
	case launchDuration:
		s.phase = launchProgram
		return len(w) <= 5
	case launchTransfer:
		if w[0] == '-' {
			return !quoted
		}
		var host []byte
		switch {
		case sliceHasPrefixASCII(w, "http://"):
			host = w[7:]
		case sliceHasPrefixASCII(w, "https://"):
			host = w[8:]
		}
		s.phase = launchPipe
		return len(host) > 0 && (isASCIIAlphaByte(host[0]) || jsonDigit(host[0]))
	case launchReceiver:
		switch launchExecutable(w) {
		case "shell", "python", "perl", "php", "ruby", "node", "lua":
			s.phase, s.role = launchStdin, launchPipeline
			return true
		}
	case launchStdin:
		s.phase = launchDone
		return string(w) == "-" || string(w) == "-s"
	case launchOption:
		switch s.program {
		case "shell":
			if len(w) < 2 || w[0] != '-' {
				return false
			}
			if w[len(w)-1] != 'c' {
				return true // another option must still select command-string mode
			}
		case "windows":
			if !eqFoldASCII(w, "/c") && !eqFoldASCII(w, "/k") {
				return false
			}
		case "python":
			if string(w) != "-c" {
				return false
			}
		case "php":
			if string(w) != "-r" {
				return false
			}
		default:
			if string(w) != "-e" {
				return false
			}
		}
		s.phase = launchOperand
		return true
	case launchOperand:
		s.phase, s.role = launchDone, launchCommand
		switch s.program {
		case "shell":
			switch string(w) {
			case "id", "whoami", "hostname", "pwd", "uname", "ls", "groups":
				return true
			}
		case "windows":
			if eqFoldASCII(w, "net") {
				s.phase = launchNet
				return true
			}
			return eqFoldASCII(w, "whoami") || eqFoldASCII(w, "ipconfig") || eqFoldASCII(w, "systeminfo") ||
				eqFoldASCII(w, "hostname") || eqFoldASCII(w, "tasklist") || eqFoldASCII(w, "dir")
		default:
			s.role = launchProcess
			return quoted && s.script.found && s.script.depth == 0 && s.script.quote == 0
		}
	case launchNet:
		s.phase = launchDone
		return eqFoldASCII(w, "user") || eqFoldASCII(w, "share") || eqFoldASCII(w, "view")
	}
	return false
}

// Bind a receiver or import to an identifier boundary, so a longer
// unrelated namespace cannot acquire a process API by suffix.
func launchReceiverIs(prefix []byte, name string) bool {
	i := len(prefix) - len(name)
	return i >= 0 && string(prefix[i:]) == name && (i == 0 || !sqlNameByte(prefix[i-1]) && prefix[i-1] != '.')
}

// A call must bind to a process API of this interpreter. Skip quoted
// strings, including literal examples passed to output functions.
type inlineCall struct {
	quote                        byte
	start, depth, call           int
	found, operand, childProcess bool
}

func (p *inlineCall) step(program string, b []byte, i int, c byte) bool {
	if p.quote != 0 {
		if c == p.quote {
			if program == "node" && string(b[p.start:i]) == "child_process" && launchReceiverIs(b[:p.start-1], "require(") {
				p.childProcess = true
			}
			p.quote, p.start = 0, 0
		}
		return true
	}
	if p.call != 0 && c != ')' && c != ' ' && c != '\t' {
		p.operand = true
	}
	if sqlNameByte(c) {
		if p.start == 0 {
			p.start = i
		}
		return true
	}
	switch c {
	case '\'', '"':
		p.quote, p.start = c, i+1
		return true
	case '#', '/', '\\', '`':
		return false
	case '(':
		p.depth++
		if p.start != 0 && p.call == 0 && p.processAPI(program, b[:p.start], b[p.start:i]) {
			p.call, p.operand = p.depth, false
		}
	case ')':
		if p.depth == 0 {
			return false
		}
		if p.depth == p.call {
			p.found, p.call = p.found || p.operand, 0
		}
		p.depth--
	}
	p.start = 0
	return true
}

func (p *inlineCall) processAPI(program string, prefix, name []byte) bool {
	switch program {
	case "python":
		switch string(name) {
		case "system", "popen":
			return launchReceiverIs(prefix, "os.")
		case "Popen", "call", "check_output", "run":
			return launchReceiverIs(prefix, "subprocess.")
		}
	case "node":
		return p.childProcess && (string(name) == "exec" || string(name) == "execSync" || string(name) == "spawn" || string(name) == "spawnSync")
	case "lua":
		return string(name) == "execute" && launchReceiverIs(prefix, "os.")
	case "php", "perl", "ruby":
		return string(name) == "exec" || string(name) == "system" || program == "php" && (string(name) == "shell_exec" || string(name) == "passthru")
	}
	return false
}
