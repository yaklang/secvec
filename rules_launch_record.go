package secvec

import (
	"github.com/yaklang/secvec/internal/fieldplan"
)

// An instruction slot in a configuration record can itself contain a
// complete launcher. Do not treat arbitrary prose, labels or a second
// property as part of the command. Every consumer owns its delimiters.
func commandRecord(b []byte) bool {
	if len(b) < 12 || len(b) > maxProofBytes {
		return false
	}
	if b[0] == '{' || b[0] == '[' && len(b) > 1 && b[1] == '{' {
		return false
	}
	if findByte(b, '\n') < 0 {
		return assignedSubstitution(b)
	}
	for len(b) > 0 {
		line, rest := nextHTTPLine(b)
		b = rest
		line = trimScalar(line)
		if len(line) < 6 || line[0] == '#' || line[0] == ';' {
			continue
		}
		if operandStarts(line, "- ") {
			line = trimScalar(line[2:])
		}
		if operandStarts(line, "&& ") {
			line = trimScalar(line[3:])
			if transferReceiver(line) {
				return true
			}
			continue
		}
		if propertyCommand(line) || assignedSubstitution(line) || scheduledTransfer(line) || documentDestination(line) ||
			directiveTransfer(line) || privilegedMutation(line) {
			return true
		}
		i := 0
		for i < len(line) && (sqlNameByte(line[i]) || line[i] == '-') {
			i++
		}
		if i == 0 || i == len(line) {
			continue
		}
		key, v := line[:i], trimScalar(line[i:])
		if len(v) == 0 {
			continue
		}
		if v[0] == '=' || v[0] == ':' {
			isEq := v[0] == '='
			v = trimScalar(v[1:])
			if !instructionName(key) {
				if isEq && iniInterruptedAssignment(v) {
					return true
				}
				continue
			}
		} else if !eqFoldASCII(key, "run") && !eqFoldASCII(key, "sh") {
			continue
		}
		if len(v) >= 2 && v[0] == '[' && v[len(v)-1] == ']' {
			v = trimScalar(v[1 : len(v)-1])
		}
		if instructionCommand(unquoteOperand(v)) {
			return true
		}
	}
	return false
}

func instructionName(key []byte) bool {
	var name [24]byte
	if len(key) > len(name) {
		return false
	}
	for i, c := range key {
		name[i] = asciiLowerLUT[c]
	}
	return instructionKey(name[:len(key)])
}

func instructionKey(key []byte) bool {
	switch string(key) {
	case "run", "cmd", "command", "exec", "script", "shell", "sh", "inline", "entrypoint",
		"pre_hook", "post_hook", "preinstall", "install", "postinstall", "execstart", "execstartpre", "execstartpost", "execstop":
		return true
	}
	return false
}

func instructionCommand(v []byte) bool {
	v = trimScalar(v)
	if len(v) < 3 || len(v) > 512 {
		return false
	}
	if transferReceiver(v) || completeLaunchBytes(v) || interruptedOperation(v) || stagedMutation(v) || privilegedMutation(v) {
		return true
	}
	prog, rest := programWord(v)
	flag, arg := programWord(rest)
	if fieldplan.ProgramClass(prog) == "shell" && (string(flag) == "-c" || string(flag) == "-lc") {
		body := unquoteOperand(arg)
		return explicitShellBody(body) || namespaceLaunch(body)
	}
	if string(programBase(prog)) == "chmod" && (string(flag) == "+x" || string(flag) == "u+x" || string(flag) == "755") {
		file, after := programWord(arg)
		join, target := programWord(after)
		return fieldplan.TokenUnit(file).HasAny(fieldplan.UnitStage) && string(join) == "&&" && string(target) == string(file)
	}
	if string(programBase(prog)) == "echo" {
		return decoderReceiver(rest)
	}
	if string(programBase(prog)) == "tar" {
		// An archive sent to a socket needs both the output stream
		// and the receiver. Ordinary commands that write a file fail.
		source, receiver, pipe := takeOperand(rest, '|')
		if !pipe {
			return false
		}
		mode, operands := programWord(source)
		dest, path := programWord(operands)
		if len(mode) > 0 && mode[0] == '-' {
			mode = mode[1:]
		}
		net, args := programWord(trimScalar(receiver))
		host, port := programWord(args)
		return len(mode) >= 2 && findByte(mode, 'c') >= 0 && mode[len(mode)-1] == 'f' && string(dest) == "-" &&
			fieldplan.TokenUnit(path).HasAny(fieldplan.UnitFile) && (string(net) == "nc" || string(net) == "netcat") && fieldplan.TokenUnit(host).HasAny(fieldplan.UnitNativeName) &&
			len(port) <= 5 && fieldplan.TokenUnit(port).HasAny(fieldplan.UnitDecimal)
	}
	return false
}

func propertyCommand(line []byte) bool {
	const start, delim, end = "<property><name>", "</name><value>", "</value></property>"
	if len(line) <= len(start)+len(delim)+len(end) || !sliceHasPrefixASCII(line, start) || !sliceHasSuffixASCII(line, end) {
		return false
	}
	p := line[len(start) : len(line)-len(end)]
	i := findByte(p, '<')
	return i > 0 && fieldplan.TokenUnit(p[:i]).HasAny(fieldplan.UnitNativeName) && sliceHasPrefixASCII(p[i:], delim) && transferReceiver(p[i+len(delim):])
}

func assignedSubstitution(line []byte) bool {
	// Require both delimiters in one attribute. A lone inline code
	// example in a log message cannot become a substitution.
	for len(line) > 0 {
		i := findByte(line, '=')
		if i < 1 || i+2 >= len(line) {
			return false
		}
		v := line[i+1:]
		if sqlNameByte(line[i-1]) {
			if v[0] == 0x60 {
				body, tail, closed := takeOperand(v[1:], 0x60)
				if closed && (len(tail) == 0 || trimWSLUT[tail[0]]) && (redirectedCommand(body) || stagedMutation(body)) {
					return true
				}
			}
			if operandStarts(v, "$(") && v[len(v)-1] == ')' && transferReceiver(v) {
				return true
			}
		}
		line = v
	}
	return false
}

func iniInterruptedAssignment(v []byte) bool {
	semi := findByte(v, ';')
	if semi < 1 || semi > 64 || findByte(v[:semi], ' ') >= 0 || findByte(v[:semi], '\t') >= 0 {
		return false
	}
	return interruptedOperation(v)
}
