package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// A prefix only wakes the reducer. Each track must finish the entire
// invocation by itself. No joining words across fields or decode layers.
func (m *docContextModule) scalarLaunches(b *ragel.Builder) {
	result := b.Reg("scalar_launch")
	m.spec.regs.scalarLaunch = result
	navResult := m.spec.regs.scalarNavBehavior
	id := b.RegisterTrackState("scalar_launch", false, func() ragel.TrackState {
		return &launchState{result: result, navResult: navResult}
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
		if c.TrackLen() > 512 {
			return
		}
		mb := c.MatchedBytes()
		if len(mb) != c.MatchEnd() || len(mb) > 512 {
			return
		}
		c.EnterSubMachine(id)
		s := c.TrackState(id).(*launchState)
		s.n = copy(s.buf[:], mb)
	}
	b.OnPrefix(ragel.PrefixSOI, false, runUnbounded, unboundedPOSIX...)
	b.OnPrefix(ragel.PrefixSOI, true, runUnbounded, `c:\`, "c:/", `d:\`, "d:/")
	b.OnPrefixTrack(ragel.PrefixSOI, ragel.TrackMaskRaw, false, runUnbounded, rawEnv...)
	b.OnPrefixTrack(ragel.PrefixSOI, ragel.TrackMaskDecoded, false, runUnbounded, decEnv...)

	// Require the first separator in the trie for programs whose
	// production always takes arguments. Keep POSIX commands case-exact
	// so capitalized English prose stays inside C99 Batch8.
	var boundedPOSIX []string
	var boundedPOSIXPlus []string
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
		if len(name) >= 2 {
			boundedPOSIXPlus = append(boundedPOSIXPlus, name+"+")
		}
	}
	var boundedCaseless []string
	var boundedCaselessPlus []string
	for _, name := range [...]string{"dir", "reg", "dir.exe", "reg.exe"} {
		boundedCaseless = append(boundedCaseless, name+" ", name+"\t")
		boundedCaselessPlus = append(boundedCaselessPlus, name+"+")
	}
	for _, name := range [...]string{
		"cmd", "curl", "whoami", "ipconfig", "systeminfo", "hostname", "tasklist",
		"quser", "qwinsta", "qprocess", "query", "schtasks", "sc",
		"net", "net1", "netstat", "regsvr32", "type", "wmic", "powershell", "pwsh",
		"msiexec", "cscript", "wscript", "mshta", "hh", "rundll32", "certutil", "bitsadmin", "msbuild",
		"pcalua", "cdb", "mavinject", "odbcconf", "xwizard", "installutil",
	} {
		boundedCaseless = append(boundedCaseless, name+" ", name+"\t", name+".exe ", name+".exe\t")
		boundedCaselessPlus = append(boundedCaselessPlus, name+"+", name+".exe+")
	}
	runBounded := func(c *ragel.ActionCtx) {
		mb, z := c.MatchedBytes(), c.MatchEnd()
		if z < 2 || len(mb) != z || c.TrackLen() > 512 {
			return
		}
		if c.Track() == ragel.TrackDecoded && !decodedLaunchPossible(c, mb[:z-1]) {
			return
		}
		probe := launchState{result: result, navResult: navResult}
		probe.n = copy(probe.buf[:], mb)
		if !probe.word(probe.buf[:z], probe.buf[:z-1]) {
			return
		}
		probe.start = z
		c.EnterSubMachine(id)
		s := c.TrackState(id).(*launchState)
		*s = probe
	}
	runBoundedPlus := func(c *ragel.ActionCtx) {
		mb, z := c.MatchedBytes(), c.MatchEnd()
		if z < 3 || len(mb) != z || c.TrackLen() > 512 {
			return
		}
		probe := launchState{result: result, navResult: navResult, plusOnly: true}
		probe.n = copy(probe.buf[:], mb)
		probe.buf[z-1] = ' '
		if !probe.word(probe.buf[:z], probe.buf[:z-1]) {
			return
		}
		probe.start = z
		c.EnterSubMachine(id)
		s := c.TrackState(id).(*launchState)
		*s = probe
	}
	b.OnPrefix(ragel.PrefixSOI, false, runBounded, boundedPOSIX...)
	b.OnPrefix(ragel.PrefixSOI, true, runBounded, boundedCaseless...)
	b.OnPrefixTrack(ragel.PrefixSOI, ragel.TrackMaskRaw, false, runBoundedPlus, boundedPOSIXPlus...)
	b.OnPrefixTrack(ragel.PrefixSOI, ragel.TrackMaskRaw, true, runBoundedPlus, boundedCaselessPlus...)
}

// Each accepting alternative of these productions requires an option.
// During streaming the decoded view may still be a prefix. Absence of
// an option marker is conclusive only once the view owns the final raw
// byte, including any trailing transport escape.
func decodedLaunchPossible(c *ragel.ActionCtx, program []byte) bool {
	switch string(program) {
	case "ls", "tar", "find", "expect":
		st := c.Stats()
		n := c.TrackLen()
		rawLen := c.RawLen()
		if !st.HasDecoded || st.NormLen != n || st.BytesTotal != rawLen || maskHas(&st.NormByteMask, '-') {
			return true
		}
		_, end := c.Scratch().NormRawRange(n-1, n)
		return end != rawLen
	}
	return true
}

const (
	launchPipeline = fielddecision.PipelineArgument
	launchCommand  = fielddecision.CommandArgument
	launchProcess  = fielddecision.ExpressionArgument
	launchAddress  = fielddecision.AddressArgument
)

type launchPhase uint8

const (
	launchProgram launchPhase = iota
	launchDuration
	launchSignal
	launchOption
	launchOperand
	launchDelay
	launchHost
	launchPort
	launchArguments
	launchPhrase
	launchShellTail
	launchInput
	launchRoot
	launchDone
	launchRejected
)

type launchState struct {
	result                ragel.RegID
	navResult             ragel.RegID
	start, n              int
	phase                 launchPhase
	program               string
	role                  int32
	quote                 byte
	wrapped, preserveCase bool
	closed                bool
	plusOnly              bool
	output                uint16
	settingAt, settingEnd uint16
	phrase                ragel.PhraseReader
	args                  launchArgs
	buf                   [512]byte
}

func (s *launchState) Reset() { *s = launchState{result: s.result, navResult: s.navResult} }

func launchSeparator(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '|' || ch == ';' || ch == '&'
}

func (s *launchState) Step(c *ragel.ActionCtx, ch byte) bool {
	i := c.MatchStart()
	if i >= len(s.buf) {
		s.phase = launchRejected
		return false
	}
	if s.plusOnly {
		if ch == ' ' {
			s.phase = launchRejected
			return false
		}
		if ch == '+' {
			ch = ' '
		}
	}
	s.buf[i] = ch
	s.n = i + 1
	if s.step(s.buf[:s.n], i, ch) {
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
	// A compiled argument production has exclusive ownership through EOF.
	if s.phase == launchPhrase {
		return s.phrase.Put(ch) || s.preserveCase
	}
	if s.quote != 0 {
		if ch == s.quote {
			s.quote, s.closed = 0, true
			return true
		}
		return true
	}
	if s.closed && !launchSeparator(ch) {
		return false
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
		if ch == '|' && s.phase == launchArguments && s.args.downloadPipe(b) {
			s.phase, s.role = launchPhrase, launchPipeline
			s.phrase = fieldplan.ReceiverEntry().Start()
			return true
		}
		return ch == ' ' || ch == '\t'
	case '`':
		return false
	case '#', '\\':
		return ch != '#' && (s.phase == launchArguments || s.phase == launchProgram && i >= 2 && b[1] == ':')
	default:
		// Validate option alphabets as the scanner advances. A completed
		// option has to be followed by a separator, never another letter.
		switch s.phase {
		case launchDuration:
			return jsonDigit(ch) || i == s.start && ch == '-' || i == s.start+1 && ch == 's' && b[i-1] == '-'
		}
	}
	return true
}

func (s *launchState) OnEOF(c *ragel.ActionCtx) {
	if c.Track() == ragel.TrackDecoded && (s.preserveCase ||
		s.phrase.Active() && s.phrase.Facts().Entered&fieldplan.PhraseOriginalCase != 0) {
		// Case selects the operation, so a search spelling is insufficient.
		if s.originalLaunch(c) {
			c.SetReg(s.result, s.role)
		}
		return
	}
	if s.phase == launchRejected || s.n != c.TrackLen() || !s.complete(s.buf[:s.n]) {
		return
	}
	if s.settingEnd != 0 {
		if c.Track() == ragel.TrackRaw {
			if !s.validSource(s.buf[:s.n]) {
				return
			}
		} else if !s.originalLaunch(c) {
			return
		}
	}
	if s.plusOnly {
		if s.navResult != 0 && c.Reg(s.navResult) == 0 {
			c.SetReg(s.navResult, scalarBehCommand|0x1000)
		}
		return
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
	if s.phase == launchPhrase {
		result := s.phrase.Facts()
		if result.Status != 0 || result.Output&fieldplan.PhraseComplete == 0 {
			return false
		}
		role, status := committedArgument(result.Output)
		s.role = role
		return status == 0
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
	return s.phase == launchDone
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

func (s *launchState) word(b, w []byte) bool {
	quoted := w[0] == '\'' || w[0] == '"'
	if quoted {
		if len(w) < 3 || w[len(w)-1] != w[0] || s.phase != launchOperand && s.phase != launchArguments && s.phase != launchRoot {
			return false
		}
		w = w[1 : len(w)-1]
	}
	switch s.phase {
	case launchShellTail:
		return !quoted && len(b)-int(s.output) <= 128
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
				s.phase, s.role = launchPhrase, launchCommand
				s.phrase = fieldplan.SourceEntry().Start()
				return true
			case "eval":
				s.phase, s.role = launchPhrase, launchCommand
				s.phrase = fieldplan.ExpressionEntry().Start()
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
				s.phase, s.role = launchDone, launchCommand
				if u.HasAny(fieldplan.UnitExtended) {
					s.phase, s.output = launchShellTail, uint16(s.start)
				}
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
		head := fieldplan.IdentifyProgram(w)
		if head.Selected && (head.Tool == "" || !s.wrapped) {
			s.phrase = head.Tail.Start()
			s.preserveCase = head.Tool == "zip" || head.Tool == "sendmail"
			s.phase, s.role = launchPhrase, launchCommand
			if head.Expression {
				s.role = launchProcess
			} else if head.Role == "network" {
				s.role = launchAddress
			}
			return true
		}
		if !s.wrapped && head.Tool != "" {
			s.args.name, s.args.posix = head.Tool, true
			s.phase, s.role = launchArguments, launchCommand
			return true
		}
		s.program = head.Role
		s.phase = launchOption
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
	case launchHost:
		s.phase = launchPort
		return connectionHost(w)
	case launchPort:
		s.phase, s.role = launchDone, launchAddress
		return connectionPort(w)
	case launchDelay:
		s.phase, s.role = launchDone, launchCommand
		return delayValue(w)
	case launchOption:
		switch s.program {
		case "windows":
			if eqFoldASCII(w, "/d") || eqFoldASCII(w, "/s") || eqFoldASCII(w, "/q") {
				return true
			}
			if !eqFoldASCII(w, "/c") && !eqFoldASCII(w, "/k") && !eqFoldASCII(w, "/r") {
				return false
			}
		default:
			return false
		}
		s.phase = launchOperand
		return true
	case launchOperand:
		s.phase, s.role = launchDone, launchCommand
		switch s.program {
		case "windows":
			return s.beginNative(w, true) || fieldplan.TokenUnit(w).HasAny(fieldplan.UnitOperation)
		}

	}
	return false
}
