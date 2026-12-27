package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// A prefix only wakes the reducer. Each track must finish the entire
// invocation by itself. No joining words across fields or decode layers.
func (m *docContextModule) scalarLaunches(b *ragel.Builder) {
	result := b.Reg("scalar_launch")
	m.spec.regs.scalarLaunch = result
	id := b.RegisterTrackState("scalar_launch", false, func() ragel.TrackState {
		return &launchState{result: result}
	})
	unboundedPOSIX := []string{"/bin/", "/usr/bin/"}
	for _, interp := range [...]string{"python", "pypy", "perl"} {
		for d := byte('0'); d <= '9'; d++ {
			unboundedPOSIX = append(unboundedPOSIX, interp+string(d))
		}
	}
	rawEnv := []string{
		"LD_PRELOAD=", "LD_LIBRARY_PATH=", "DYLD_INSERT_LIBRARIES=", "DYLD_LIBRARY_PATH=",
		"PYTHONPATH=", "PATH=", "NODE_OPTIONS=", "RUBYOPT=",
		"JAVA_TOOL_OPTIONS=", "JDK_JAVA_OPTIONS=", "_JAVA_OPTIONS=", "BASH_ENV=", "GIT_SSH_COMMAND=",
	}
	decEnv := []string{
		"ld_preload=", "ld_library_path=", "dyld_insert_libraries=", "dyld_library_path=",
		"pythonpath=", "path=", "node_options=", "rubyopt=",
		"java_tool_options=", "jdk_java_options=", "_java_options=", "bash_env=", "git_ssh_command=",
	}
	runUnbounded := func(c *ragel.ActionCtx) {
		buf := c.TrackBytes()
		if len(buf) > 512 {
			return
		}
		probe := launchState{result: result}
		for i := c.MatchEnd(); i < len(buf); i++ {
			if !probe.step(buf, i, buf[i]) {
				return
			}
		}
		if c.Track() != ragel.TrackDecoded {
			probe.OnEOF(c)
			return
		}
		c.EnterSubMachine(id)
	}
	b.OnPrefix(ragel.PrefixSOI, false, runUnbounded, unboundedPOSIX...)
	b.OnPrefixTrack(ragel.PrefixSOI, ragel.TrackMaskRaw, false, runUnbounded, rawEnv...)
	b.OnPrefixTrack(ragel.PrefixSOI, ragel.TrackMaskDecoded, false, runUnbounded, decEnv...)

	// Require the first separator in the trie for programs whose
	// production always takes arguments. Keep POSIX commands case-exact
	// so capitalized English prose stays inside C99 Batch8.
	var boundedPOSIX []string
	for _, name := range [...]string{
		".", "gs", "sh", "su", "cat", "ps", "ls", "nc", "ncat", "netcat",
		"tar", "zip", "sendmail", "find", "sed", "awk", "gawk", "convert", "magick", "expect", "tclsh",
		"tee", "ffmpeg", "soffice", "libreoffice",
		"busybox", "timeout", "env", "ash", "bash", "dash", "ksh", "zsh",
		"wget", "python", "pypy", "php", "perl", "node", "nodejs", "ruby", "lua", "luajit", "rscript", "Rscript",
		"csh", "tcsh", "fish", "mksh", "builtin", "xargs", "chroot", "setpriv", "source", "doas", "sudo", "nohup", "exec", "command", "eval", "setsid",
		"host", "dig", "nslookup", "ping", "ping6", "getent", "git",
	} {
		boundedPOSIX = append(boundedPOSIX, name+" ", name+"\t")
	}
	var boundedCaseless []string
	for _, name := range [...]string{"dir", "reg", "dir.exe", "reg.exe"} {
		boundedCaseless = append(boundedCaseless, name+" ", name+"\t")
	}
	for _, name := range [...]string{
		"cmd", "curl", "whoami", "ipconfig", "tasklist", "net", "net1", "netstat", "regsvr32", "type", "wmic", "powershell", "pwsh",
		"msiexec", "cscript", "wscript", "mshta", "hh", "rundll32", "certutil", "bitsadmin", "msbuild",
		"pcalua", "cdb", "mavinject", "odbcconf", "xwizard", "installutil",
	} {
		boundedCaseless = append(boundedCaseless, name+" ", name+"\t", name+".exe ", name+".exe\t")
	}
	runBounded := func(c *ragel.ActionCtx) {
		buf, z := c.TrackBytes(), c.MatchEnd()
		if z < 2 || z > len(buf) || len(buf) > 512 {
			return
		}
		if c.Track() == ragel.TrackDecoded && !decodedLaunchPossible(c, buf[:z-1]) {
			return
		}
		probe := launchState{result: result}
		if !probe.word(buf, buf[:z-1]) {
			return
		}
		probe.start = z
		for i := z; i < len(buf); i++ {
			if !probe.step(buf, i, buf[i]) {
				return
			}
		}
		if c.Track() != ragel.TrackDecoded {
			probe.OnEOF(c)
			return
		}
		c.EnterSubMachine(id)
		s := c.TrackState(id).(*launchState)
		if !s.word(buf, buf[:z-1]) {
			s.phase = launchRejected
			c.ParkSubMachine(id)
			return
		}
		s.start = z
	}
	b.OnPrefix(ragel.PrefixSOI, false, runBounded, boundedPOSIX...)
	b.OnPrefix(ragel.PrefixSOI, true, runBounded, boundedCaseless...)
}

// Each accepting alternative of these productions requires an option.
// During streaming the decoded view may still be a prefix. Absence of
// an option marker is conclusive only once the view owns the final raw
// byte, including any trailing transport escape.
func decodedLaunchPossible(c *ragel.ActionCtx, program []byte) bool {
	switch string(program) {
	case "ls", "tar", "find", "expect":
		st := c.Stats()
		n := len(c.TrackBytes())
		if !st.HasDecoded || st.NormLen != n || st.BytesTotal != len(c.RawInput()) || maskHas(&st.NormByteMask, '-') {
			return true
		}
		_, end := c.Scratch().NormRawRange(n-1, n)
		return end != len(c.RawInput())
	}
	return true
}

const (
	launchPipeline int32 = iota + 1
	launchCommand
	launchProcess
	launchAddress
)

type launchPhase uint8

const (
	launchProgram launchPhase = iota
	launchDuration
	launchSignal
	launchOptionValue
	launchTransfer
	launchMethod
	launchData
	launchDestination
	launchPipe
	launchReceiver
	launchCopy
	launchCopyPipe
	launchStdin
	launchOption
	launchOperand
	launchNetwork
	launchCount
	launchTarget
	launchDelay
	launchHost
	launchPort
	launchSave
	launchAnd
	launchFileReceiver
	launchFile
	launchArguments
	launchShellTail
	launchInput
	launchRoot
	launchSource
	launchDone
	launchRejected
)

type launchState struct {
	result                ragel.RegID
	start                 int
	phase                 launchPhase
	program               string
	role                  int32
	quote                 byte
	wrapped               bool
	closed                bool
	output, outputEnd     uint16
	settingAt, settingEnd uint16
	script                inlineCall
	args                  launchArgs
}

func (s *launchState) Reset() { *s = launchState{result: s.result} }

func launchSeparator(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '|' || ch == ';' || ch == '&'
}

func (s *launchState) Step(c *ragel.ActionCtx, ch byte) bool {
	if s.step(c.TrackBytes(), c.MatchStart(), ch) {
		return true
	}
	// A parked track still receives OnEOF. Do not interpret the
	// unconsumed suffix as the last operand of a rejected production.
	s.phase = launchRejected
	return false
}

func (s *launchState) step(b []byte, i int, ch byte) bool {
	if i >= 512 || ch < 32 && ch != '\t' || ch >= 127 {
		return false
	}
	if s.phase == launchInput {
		return true
	}
	if ch == '<' && i == s.start && s.quote == 0 && s.acceptInput(b) {
		s.phase, s.role = launchInput, launchCommand
		return true
	}
	// Do not let an inner call terminate the quoted script or let a
	// closed argument absorb text from the next token.
	script := s.phase == launchOperand && s.program != "shell" && s.program != "windows"
	if s.quote != 0 {
		if ch == s.quote && (!script || s.script.depth == 0 && s.script.quote == 0) {
			s.quote, s.closed = 0, true
			return true
		}
		if script {
			return s.script.step(s.program, b, i, ch)
		}
		return s.phase != launchTransfer || ch != ' ' && ch != '\t' && ch != '|'
	}
	if script && !s.closed {
		firstQuote := i == s.start && (ch == '\'' || ch == '"')
		if !firstQuote && (s.script.quote != 0 || !launchSeparator(ch)) {
			return s.script.step(s.program, b, i, ch)
		}
	}
	if s.phase == launchAnd {
		s.phase, s.start = launchFileReceiver, i+1
		return ch == '&'
	}
	if s.closed && !launchSeparator(ch) {
		return false
	}
	// A final find action terminator belongs to that argument. Do
	// not reuse it to continue scanning an unrelated command.
	if ch == ';' && s.phase == launchArguments && s.args.name == "find" && i+1 == len(b) &&
		(i == s.start || i == s.start+1 && b[s.start] == '\\') {
		s.start = i
		return true
	}
	switch ch {
	case '\'', '"':
		if i != s.start && s.phase == launchProgram && b[i-1] == '=' && settingName(b[s.start:i-1]) {
			s.quote = ch
			return true
		}
		if i != s.start && !(s.phase == launchArguments && (ch == '"' && (b[i-1] == ':' || b[i-1] == '=') ||
			s.args.posix && b[i-1] == '=')) {
			return false
		}
		s.quote = ch
	case ' ', '\t', '|', ';', '&':
		if i > s.start && !s.word(b, b[s.start:i]) {
			return false
		}
		s.start, s.closed = i+1, false
		if ch == '|' {
			if s.phase == launchArguments && s.args.downloadPipe(b) {
				s.phase = launchPipe
			}
			if s.phase != launchPipe && s.phase != launchCopyPipe {
				return false
			}
			s.phase = launchReceiver
		} else if ch == ';' || ch == '&' {
			if s.phase != launchPipe || s.outputEnd == 0 {
				return false
			}
			s.phase = launchFileReceiver
			if ch == '&' {
				s.phase = launchAnd
			}
		}
	case '`':
		return s.phase == launchTransfer || s.phase == launchNetwork || s.phase == launchTarget || s.phase == launchData
	case '#', '\\':
		return ch != '#' && (s.phase == launchArguments || s.phase == launchProgram && i >= 2 && b[1] == ':')
	default:
		// Validate option alphabets as the scanner advances. A completed
		// option has to be followed by a separator, never another letter.
		switch s.phase {
		case launchDuration:
			return jsonDigit(ch) || i == s.start && ch == '-' || i == s.start+1 && ch == 's' && b[i-1] == '-'
		case launchTransfer:
			if b[s.start] == '-' {
				return isASCIIAlphaByte(ch) || ch == '-'
			}

		}
	}
	return true
}

func (s *launchState) OnEOF(c *ragel.ActionCtx) {
	if s.phase == launchArguments && c.Track() == ragel.TrackDecoded && (s.args.name == "zip" || s.args.name == "sendmail" || s.args.name == "curl_config") {
		// Case selects the operation, so a search spelling is insufficient.
		if s.originalLaunch(c) {
			c.SetReg(s.result, s.role)
		}
		return
	}
	if s.phase == launchRejected || !s.complete(c.TrackBytes()) {
		return
	}
	if s.settingEnd != 0 {
		if c.Track() == ragel.TrackRaw {
			if !s.validSource(c.RawInput()) {
				return
			}
		} else if !s.originalLaunch(c) {
			return
		}
	}
	c.SetReg(s.result, s.role)
}

func (s *launchState) complete(b []byte) bool {
	if len(b) > 512 || s.quote != 0 || s.start >= len(b) {
		return false
	}
	if s.phase == launchInput {
		return s.inputTail(b[s.start:])
	}
	if !s.word(b, b[s.start:]) {
		return false
	}
	if s.phase == launchArguments {
		return s.args.match(b)
	}
	if s.phase == launchShellTail {
		return fieldplan.TokenUnit(b[s.output:]).HasAny(fieldplan.UnitOperation)
	}
	return s.phase == launchDone || s.phase == launchStdin
}

func (s *launchState) validSource(raw []byte) bool {
	if s.settingEnd == 0 {
		return true
	}
	return int(s.settingEnd) <= len(raw) && originalSetting(raw[s.settingAt:s.settingEnd])
}

// Transport decoders may produce a literal value distinct from both
// search tracks. Use exactly the same grammar, including EOF checks.
func completeLaunchBytes(b []byte) bool {
	if len(b) < 6 || len(b) > 512 || !isASCIIAlphaByte(b[0]) && b[0] != '/' && b[0] != '_' {
		return false
	}
	var s launchState
	for i, c := range b {
		if !s.step(b, i, c) {
			return false
		}
	}
	return s.complete(b) && s.validSource(b)
}

func programBase(b []byte) []byte {
	if len(b) >= 9 && string(b[:9]) == "/usr/bin/" {
		b = b[len("/usr/bin/"):]
	} else if len(b) >= 5 && string(b[:5]) == "/bin/" {
		b = b[5:]
	}
	return b
}

func (s *launchState) acceptOption(u fieldplan.Unit) bool {
	switch {
	case u.HasAny(fieldplan.UnitValue):
		s.phase = launchOptionValue
	case u.HasAny(fieldplan.UnitBody):
		s.phase = launchOperand
	default:
		return u.HasAny(fieldplan.UnitOption)
	}
	return true
}

// These commands may consume options and a path. Preserve the bounds
// of their operand list. A quoted command cannot absorb more words.
func (s *launchState) acceptOperation(u fieldplan.Unit, quoted bool) {
	s.phase, s.role = launchDone, launchCommand
	if !quoted && u.HasAny(fieldplan.UnitExtended) {
		s.phase, s.output = launchShellTail, uint16(s.start)
	}
}

func (s *launchState) word(b, w []byte) bool {
	literal := w[0] == '\''
	quoted := w[0] == '\'' || w[0] == '"'
	if quoted {
		if len(w) < 3 || w[len(w)-1] != w[0] || s.phase != launchOperand && s.phase != launchTransfer &&
			s.phase != launchNetwork && s.phase != launchTarget && s.phase != launchArguments && s.phase != launchSource && s.phase != launchRoot && s.phase != launchSave && s.phase != launchFile &&
			s.phase != launchData && s.phase != launchDestination {
			return false
		}
		w = w[1 : len(w)-1]
	}
	switch s.phase {
	case launchShellTail:
		return !quoted && len(b)-int(s.output) <= 128
	case launchSource:
		s.phase, s.role = launchDone, launchCommand
		return fieldplan.TokenUnit(w).HasAny(fieldplan.UnitStage)
	case launchRoot:
		s.phase = launchProgram
		return fieldplan.TokenUnit(w).HasAny(fieldplan.UnitFile)
	case launchArguments:
		off := s.start
		if quoted {
			off++
		}
		return s.args.add(w, off)
	case launchProgram:
		if !s.wrapped {
			switch string(w) {
			case "source", ".":
				s.phase = launchSource
				return true
			case "eval":
				s.phase, s.program = launchOperand, "shell"
				return true
			case "chroot":
				s.phase, s.wrapped = launchRoot, true
				return true
			case "busybox", "env", "timeout", "sudo", "doas", "nohup", "exec", "command", "setsid", "builtin", "xargs", "setpriv":
				s.wrapped = true
				switch string(w) {
				case "timeout":
					s.phase = launchDuration
				case "env":
					s.program = "env"
				case "xargs":
					s.program = "xargs"
				case "setpriv":
					s.program = "setpriv"
				}
				return true
			}
		}
		if s.wrapped {
			if string(programBase(w)) == "sleep" {
				s.phase = launchDelay
				return true
			}
			if s.program == "env" && string(w) == "-i" || s.program == "xargs" && string(w) == "-I{}" || s.program == "setpriv" && string(w) == "--" {
				s.program = ""
				return true
			}
			if u := fieldplan.TokenUnit(w); u.HasAny(fieldplan.UnitOperation) {
				s.acceptOperation(u, false)
				return true
			}
		}
		if len(w) > 3 && w[1] == ':' && hasSuffixFoldASCII(w, ".exe") && fieldplan.TokenUnit(w).HasAny(fieldplan.UnitNativePath) {
			for i := len(w) - 1; i >= 0; i-- {
				if w[i] == '/' || w[i] == '\\' {
					w = w[i+1:]
					break
				}
			}
			if !eqFoldASCII(w, "cmd.exe") {
				return s.beginNative(w, false)
			}
		}
		switch string(programBase(w)) {
		case "nc", "ncat", "netcat":
			s.phase = launchHost
			return true
		}
		if (!s.wrapped || s.program == "env") && s.beginSetting(w) {
			return true
		}
		if !s.wrapped && s.beginTool(w) {
			return true
		}
		s.program = fieldplan.ProgramClass(w)
		s.phase = launchOption
		if s.program == "transfer" {
			s.args.name = endpointTool(w)
			s.phase = launchTransfer
		} else if s.program == "network" {
			s.args.name = endpointTool(w)
			s.phase = launchNetwork
		}
		return s.program != "" || s.beginNative(w, false)
	case launchSignal:
		if len(w) > 8 {
			return false
		}
		for _, b := range w {
			if !isASCIIAlphaByte(b) && !jsonDigit(b) {
				return false
			}
		}
		s.phase = launchDuration
		return true
	case launchDuration:
		if string(w) == "-s" {
			s.phase = launchSignal
			return true
		}
		s.phase = launchProgram
		return len(w) <= 5 && jsonDigit(w[0])
	case launchOptionValue:
		s.phase = launchOption
		return fieldplan.TokenUnit(w).HasAny(fieldplan.UnitSetting)
	case launchHost:
		s.phase = launchPort
		return connectionHost(w)
	case launchPort:
		s.phase, s.role = launchDone, launchAddress
		return connectionPort(w)
	case launchDelay:
		s.phase, s.role = launchDone, launchCommand
		return delayValue(w)
	case launchNetwork, launchTarget:
		if s.phase == launchNetwork {
			switch s.args.name {
			case "getent":
				s.phase = launchTarget
				return string(w) == "hosts" || string(w) == "ahosts"
			case "dig":
				if string(w) == "+short" || dnsRecordType(w) {
					s.phase = launchTarget
					return true
				}
			}
		}
		if s.phase == launchNetwork && s.args.name == "ping" && len(w) >= 2 && w[0] == '-' && (w[1] == 'c' || w[1] == 'n') {
			if len(w) > 2 {
				s.phase = launchTarget
				return len(w) <= 5 && fieldplan.TokenUnit(w[2:]).HasAny(fieldplan.UnitDecimal)
			}
			s.phase = launchCount
			return true
		}
		s.phase, s.role = launchDone, launchAddress
		return !literal && processAddress(w) || probeName(w)
	case launchCount:
		s.phase = launchTarget
		return len(w) <= 3 && fieldplan.TokenUnit(w).HasAny(fieldplan.UnitDecimal)
	case launchMethod:
		s.phase = launchTransfer
		return eqFoldASCII(w, "post") || eqFoldASCII(w, "put") || eqFoldASCII(w, "patch")
	case launchData:
		s.phase = launchDestination
		return !literal && processOutput(w)
	case launchDestination:
		s.phase, s.role = launchDone, launchAddress
		return (sliceHasPrefixASCII(w, "http://") || sliceHasPrefixASCII(w, "https://")) && browserAuthority(w)
	case launchTransfer:
		// Keep option offsets until the first non-option. A configuration
		// stream has different operand roles from a pipeline or URL.
		if s.args.name == "curl" && !quoted {
			if string(w) == "/dev/stdin" || string(w) == "/dev/fd/0" || string(w) == "-" {
				s.args.name, s.args.posix = "curl_config", true
				s.phase, s.role = launchArguments, launchCommand
				return s.args.add(w, s.start)
			}
			if w[0] == '-' {
				s.args.add(w, s.start)
			}
		}
		if w[0] == '-' {
			if s.args.name == "curl" {
				switch string(w) {
				case "-X", "--request":
					s.phase = launchMethod
				case "-d", "--data", "--data-raw", "--data-binary":
					s.phase = launchData
				}
			}
			return !quoted
		}
		var host []byte
		switch {
		case sliceHasPrefixASCII(w, "http://"):
			host = w[7:]
		case sliceHasPrefixASCII(w, "https://"):
			host = w[8:]
		}
		if !literal && (processAddress(w) || len(host) > 0 && processDestination(w)) {
			s.phase, s.role = launchDone, launchAddress
			return true
		}
		// At EOF the transfer itself can be complete. Otherwise keep
		// consuming its pipeline and require a matching receiver.
		if len(host) > 0 && (s.start+len(w) == len(b) || quoted && s.start+len(w)+2 == len(b)) && transferProbe(host) {
			s.phase, s.role = launchDone, launchAddress
			return true
		}
		s.phase = launchPipe
		return len(host) > 0 && (isASCIIAlphaByte(host[0]) || jsonDigit(host[0]))
	case launchPipe:
		if s.outputEnd != 0 || quoted || string(w) != "-o" && string(w) != "-O" && string(w) != "--output" && string(w) != "--output-document" {
			return false
		}
		s.phase = launchSave
		return true
	case launchSave:
		if len(w) < 2 || !fieldplan.TokenUnit(w).HasAny(fieldplan.UnitFile) || w[len(w)-1] == '/' {
			return false
		}
		s.output = uint16(s.start)
		if quoted {
			s.output++
		}
		s.outputEnd, s.phase = s.output+uint16(len(w)), launchPipe
		return true
	case launchFile:
		s.phase = launchDone
		return s.outputEnd != 0 && string(b[s.output:s.outputEnd]) == string(w)
	case launchCopy:
		s.phase = launchCopyPipe
		return fieldplan.TokenUnit(w).HasAny(fieldplan.UnitStage)
	case launchReceiver, launchFileReceiver:
		if s.phase == launchReceiver && string(w) == "tee" {
			s.phase = launchCopy
			return true
		}
		if s.phase == launchReceiver && (eqFoldASCII(w, "cmd.exe") || eqFoldASCII(w, "powershell.exe") || eqFoldASCII(w, "pwsh.exe")) {
			s.role, s.phase = launchPipeline, launchDone
			return true
		}
		switch fieldplan.ProgramClass(w) {
		case "shell", "python", "perl", "php", "ruby", "node", "lua":
			if s.phase == launchFileReceiver {
				s.phase = launchFile
			} else {
				s.phase = launchStdin
			}
			s.role = launchPipeline
			return true
		}
	case launchStdin:
		s.phase = launchDone
		return string(w) == "-" || string(w) == "-s"
	case launchOption:
		switch s.program {
		case "shell":
			return s.acceptOption(fieldplan.TokenUnit(w))
		case "windows":
			if eqFoldASCII(w, "/d") || eqFoldASCII(w, "/s") || eqFoldASCII(w, "/q") {
				return true
			}
			if !eqFoldASCII(w, "/c") && !eqFoldASCII(w, "/k") && !eqFoldASCII(w, "/r") {
				return false
			}
		case "python":
			switch string(w) {
			case "-E", "-O", "-OO", "-B", "-I", "-S", "-s", "-u":
				return true
			}
			if string(w) != "-c" {
				return false
			}
		case "php":
			if string(w) != "-r" {
				return false
			}
		case "node":
			if string(w) != "-e" && string(w) != "--eval" {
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
			u := fieldplan.TokenUnit(w)
			if !u.HasAny(fieldplan.UnitOperation) {
				return false
			}
			s.acceptOperation(u, quoted)
			return true
		case "windows":
			return s.beginNative(w, true) || fieldplan.TokenUnit(w).HasAny(fieldplan.UnitOperation)
		default:
			s.role = launchProcess
			return s.script.found && s.script.depth == 0 && s.script.quote == 0
		}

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
	kind                         callOperand
	open                         int
	found, operand, childProcess bool
	pipeCall, pipeOperand        bool
}

func (p *inlineCall) step(program string, b []byte, i int, c byte) bool {
	if p.quote != 0 {
		if c == p.quote {
			if p.pipeCall && p.depth == p.call && i > p.start && (b[p.start] == '|' || b[i-1] == '|') && i-p.start > 1 {
				p.pipeOperand = true
			}
			if program == "node" && (string(b[p.start:i]) == "child_process" || string(b[p.start:i]) == "node:child_process") &&
				(launchReceiverIs(b[:p.start-1], "require(") || launchReceiverIs(b[:p.start-1], "process.mainModule.require(")) {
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
		if p.start != 0 && p.call == 0 {
			name, prefix := b[p.start:i], b[:p.start]
			p.kind = inlineOperand(program, prefix, name)
			if p.kind != callOrdinary || p.processAPI(program, prefix, name) {
				p.open, p.call, p.operand = i+1, p.depth, false
				p.pipeCall, p.pipeOperand = program == "perl" && string(name) == "open", false
			}
		}
	case ')':
		if p.depth == 0 {
			return false
		}
		if p.depth == p.call {
			p.found = p.found || p.operand && (!p.pipeCall || p.pipeOperand) && p.kind.complete(b[p.open:i])
			p.call = 0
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
		case "exec", "eval":
			return len(prefix) > 0 && (prefix[len(prefix)-1] == '\'' || prefix[len(prefix)-1] == '"' || prefix[len(prefix)-1] == ';' || prefix[len(prefix)-1] == ' ')
		case "Popen", "call", "check_output", "check_call", "run":
			return launchReceiverIs(prefix, "subprocess.")
		}
	case "node":
		return p.childProcess && (string(name) == "exec" || string(name) == "execSync" || string(name) == "spawn" || string(name) == "spawnSync")
	case "r":
		return string(name) == "system" || string(name) == "system2"
	case "lua":
		return string(name) == "execute" && launchReceiverIs(prefix, "os.")
	case "php", "perl", "ruby":
		if program == "php" && string(name) == "eval" && len(prefix) > 0 && prefix[len(prefix)-1] != '.' {
			return true
		}
		if program == "perl" && (string(name) == "qx" || string(name) == "open") {
			return len(prefix) > 0 && prefix[len(prefix)-1] != '.'
		}
		return string(name) == "exec" || string(name) == "system" || program == "php" && (string(name) == "shell_exec" || string(name) == "passthru")
	}
	return false
}
