package secvec

// A single field can carry a command written with shell-specific word
// escapes. Keep segment boundaries even when adjacent letters would form
// a program name. In particular, do not turn quoted data, escaped control
// operators or Markdown spans into statement separators.
type nativeSegment struct {
	start, used       int
	words             [12]valueSpan
	n                 int
	marks, childMarks int
}

func (s *nativeSegment) finishWord() bool {
	if s.start == s.used {
		return true
	}
	if s.n == len(s.words) {
		return false
	}
	s.words[s.n] = valueSpan{uint16(s.start), uint16(s.used)}
	s.start = s.used
	s.n++
	return true
}

func escapedNativeProgram(b []byte) bool {
	if len(b) < 4 || len(b) > 512 {
		return false
	}
	if caretDoubledCmdLaunch(b) || caretPipedStatusCommand(b) {
		return true
	}
	var word [512]byte
	var s nativeSegment
	var quote, escape byte
	segments, changed := 0, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c < ' ' && c != '\t' || c >= 127 {
			return false
		}
		switch {
		case c == '^' || c == 0x60:
			if escape != 0 && escape != c || quote == '\'' || i+1 == len(b) {
				return false
			}
			escape = c
			i++
			// Under cmd /c (or /k), a second cmd.exe parse pass collapses doubled carets (^^)
			// inside the child command word. Single-pass invocations without cmd /c reject ^^.
			if escape == '^' && quote == 0 && b[i] == '^' && s.n >= 2 && i+1 < len(b) && isASCIIAlphaByte(b[i+1]) &&
				launchExecutable(word[s.words[0].lo:s.words[0].hi]) == "windows" &&
				(eqFoldASCII(word[s.words[1].lo:s.words[1].hi], "/c") || eqFoldASCII(word[s.words[1].lo:s.words[1].hi], "/k")) {
				i++
				s.childMarks++
				word[s.used] = b[i]
				s.used++
				continue
			}
			// A marked word boundary may still separate two typed
			// operands. Never erase it, or turn a quoted operator into
			// a new statement.
			if escape == '^' && b[i] == ' ' && quote == 0 && s.start < s.used && i+1 < len(b) &&
				(isASCIIAlphaByte(b[i+1]) || b[i+1] == '/' && (s.n == 0 && launchExecutable(word[s.start:s.used]) == "windows")) {
				if s.n == 0 {
					s.marks++
				}
				if !s.finishWord() {
					return false
				}
				continue
			}
			if escape == '^' && b[i] == ' ' && quote == 0 && s.start < s.used && i+1 < len(b) && isASCIIAlphaByte(b[i+1]) {
				if !s.finishWord() {
					return false
				}
				continue
			}
			if !isASCIIAlphaByte(b[i]) || s.start == s.used && s.n > 0 && escape == 0x60 {
				return false
			}
			switch s.n {
			case 0:
				s.marks++
			case 2:
				s.childMarks++
			}
			c = b[i]
		case c == '\'' || c == '"':
			if quote != 0 && quote != c {
				return false
			}
			quote ^= c
			continue
		case quote != 0:
		case c == ' ' || c == '\t':
			if !s.finishWord() {
				return false
			}
			continue
		case c == '&' || c == '|' || c == ';':
			if !s.finishWord() || !s.invocation(word[:s.used], escape) || segments == 3 {
				return false
			}
			if c != ';' && i+1 < len(b) && b[i+1] == c {
				i++
			}
			changed = changed || s.marks > 0
			s = nativeSegment{}
			segments++
			continue
		}
		word[s.used] = c
		s.used++
	}
	return escape != 0 && quote == 0 && s.finishWord() && s.invocation(word[:s.used], escape) && (changed || s.marks > 0)
}

func (s *nativeSegment) invocation(buf []byte, escape byte) bool {
	if s.n == 0 {
		return false
	}
	var w [12][]byte
	for i, span := range s.words[:s.n] {
		w[i] = buf[span.lo:span.hi]
	}
	prog, args := w[0], w[1:s.n]
	if launchExecutable(prog) == "windows" && len(args) >= 2 && (eqFoldASCII(args[0], "/c") || eqFoldASCII(args[0], "/k")) {
		prog, args = args[1], args[2:]
		s.marks += s.childMarks
	}
	if name := nativeProgram(prog); name != "" {
		if name == "script" && escape == '^' && s.marks >= 2 && len(args) == 2 && nativeName(args[1]) {
			// A relative script name needs an explicit matching engine.
			return eqFoldASCII(args[0], "//e:jscript") && fileType(args[1], ".js", ".jse") ||
				eqFoldASCII(args[0], "//e:vbscript") && fileType(args[1], ".vbs", ".vbe")
		}
		a := launchArgs{name: name, wrapped: true}
		for _, span := range s.words[s.n-len(args) : s.n] {
			a.slots[a.n].lo, a.slots[a.n].hi = span.lo, span.hi
			a.n++
		}
		if a.match(buf) {
			return true
		}
	}
	if s.marks == 0 {
		return false
	}
	if eqFoldASCII(prog, "curl") || eqFoldASCII(prog, "wget") || eqFoldASCII(prog, "Invoke-WebRequest") {
		return len(args) == 1 && remoteFile(args[0])
	}
	if eqFoldASCII(prog, "New-Object") {
		return escape == 0x60 && s.marks >= 2 && len(args) == 1 && webClientType(args[0])
	}
	return powerShellWord(prog, args, s.marks)
}

func powerShellWord(word []byte, args [][]byte, marks int) bool {
	verb, noun, compound := takeOperand(word, '-')
	if !compound {
		return marks >= 2 && eqFoldASCII(word, "iex") && len(args) == 0
	}
	get := eqFoldASCII(verb, "Get")
	if len(args) == 0 {
		return marks >= 2 && (get && (eqFoldASCII(noun, "Process") || eqFoldASCII(noun, "Service") ||
			eqFoldASCII(noun, "ComputerInfo") || eqFoldASCII(noun, "Location") || eqFoldASCII(noun, "ChildItem")) ||
			eqFoldASCII(verb, "Invoke") && eqFoldASCII(noun, "Expression"))
	}
	if eqFoldASCII(verb, "Start") && eqFoldASCII(noun, "Process") {
		return len(args) == 1 && (nativeName(args[0]) || nativePath(args[0]))
	}
	if eqFoldASCII(args[0], "-Path") || eqFoldASCII(args[0], "-LiteralPath") {
		args = args[1:]
	}
	if len(args) == 0 || !nativePath(args[0]) && !commandFile(args[0]) && !nativeName(args[0]) &&
		!(operandStarts(args[0], "./") && nativeName(args[0][2:])) {
		return false
	}
	switch {
	case get && (eqFoldASCII(noun, "Content") || eqFoldASCII(noun, "ChildItem")):
		return len(args) == 1
	case eqFoldASCII(verb, "Remove") && eqFoldASCII(noun, "Item"):
		return len(args) == 1 || len(args) == 2 && eqFoldASCII(args[1], "-Force")
	case (eqFoldASCII(verb, "Set") || eqFoldASCII(verb, "Add")) && eqFoldASCII(noun, "Content"):
		return len(args) == 3 && eqFoldASCII(args[1], "-Value") && nativeName(args[2])
	}
	return false
}

// caretDoubledCmdLaunch recognizes cmd.exe two-pass caret-delimited launcher
// syntax without spaces (e.g. cmd^^/c^^whoami, cmd.exe^^/c^^dir).
func caretDoubledCmdLaunch(b []byte) bool {
	c1 := findByte(b, '^')
	if c1 < 3 || c1+6 >= len(b) || b[c1+1] != '^' || launchExecutable(b[:c1]) != "windows" {
		return false
	}
	rest := b[c1+2:]
	if len(rest) < 5 || rest[0] != '/' || (rest[1]|32 != 'c' && rest[1]|32 != 'k') || rest[2] != '^' || rest[3] != '^' {
		return false
	}
	target := rest[4:]
	var clean [64]byte
	n := 0
	for i := 0; i < len(target); i++ {
		if target[i] == '^' {
			if i+1 >= len(target) || target[i+1] != '^' || i+2 >= len(target) || !isASCIIAlphaByte(target[i+2]) {
				return false
			}
			i++
			continue
		}
		if n >= len(clean) {
			return false
		}
		clean[n] = target[i]
		n++
	}
	return nativeStatus(clean[:n]) || completeLaunchBytes(clean[:n])
}

// caretPipedStatusCommand recognizes cmd.exe caret-escaped pipe chains
// between a native status command and a native pager/filter (e.g. dir^|more).
func caretPipedStatusCommand(b []byte) bool {
	c := findByte(b, '^')
	if c < 2 || c+3 >= len(b) || b[c+1] != '|' {
		return false
	}
	left, right := trimScalar(b[:c]), trimScalar(b[c+2:])
	if !nativeStatus(left) {
		return false
	}
	return eqFoldASCII(right, "more") || eqFoldASCII(right, "more.com") ||
		eqFoldASCII(right, "sort") || eqFoldASCII(right, "clip")
}
