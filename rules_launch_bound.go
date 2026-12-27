package secvec

import (
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Recognize a literal command assembled in the program position. Never
// expand an external variable, substitute an environment or evaluate code.
// At most three definitions can contribute to a single executable name.
func boundProgram(b []byte) bool {
	type binding struct{ key, part []byte }
	var defs [3]binding
	n := 0
	// A leading field-separator setting has its own role. Never
	// substitute it into the executable name or skip other assignments.
	if operandStarts(b, "IFS=") {
		sep, tail, ok := takeOperand(b[4:], ';')
		if !ok || len(sep) == 0 || len(sep) > 8 {
			return false
		}
		if sep[0] == '$' {
			sep = sep[1:]
		}
		sep = unquoteOperand(sep)
		if len(sep) == 0 {
			return false
		}
		for _, c := range sep {
			if c != ':' && c != ',' && !trimWSLUT[c] {
				return false
			}
		}
		b = trimScalar(tail)
	}
	for len(b) > 0 && b[0] != '$' {
		if operandStarts(b, "eval ") || operandStarts(b, "eval\t") {
			b = trimScalar(b[5:])
			break
		}
		if n == len(defs) {
			return false
		}
		field, tail, ok := takeOperand(b, ';')
		if !ok {
			return false
		}
		key, val, ok := takeOperand(field, '=')
		if !ok || !variableName(key) || !variableName(val) {
			return false
		}
		for j := 0; j < n; j++ {
			if string(defs[j].key) == string(key) {
				return false
			}
		}
		defs[n] = binding{key, val}
		n++
		b = trimScalar(tail)
	}
	if n == 0 {
		return false
	}
	var name [24]byte
	length := 0
	var used uint8
	for len(b) > 0 {
		if b[0] != '$' {
			return false
		}
		b = b[1:]
		braced := len(b) > 0 && b[0] == '{'
		if braced {
			b = b[1:]
		}
		i := 0
		for i < len(b) && sqlNameByte(b[i]) {
			i++
		}
		key := b[:i]
		b = b[i:]
		if braced {
			if len(b) == 0 || b[0] != '}' {
				return false
			}
			b = b[1:]
		}
		j := 0
		for j < n && string(key) != string(defs[j].key) {
			j++
		}
		if j == n || used&(1<<j) != 0 || length+len(defs[j].part) > len(name) {
			return false
		}
		used |= 1 << j
		length += copy(name[length:], defs[j].part)
	}
	return used == (1<<n)-1 && shellOperation(name[:length])
}

func variableName(w []byte) bool {
	if len(w) == 0 || len(w) > 24 || !(isASCIIAlphaByte(w[0]) || w[0] == '_') {
		return false
	}
	for _, c := range w[1:] {
		if !sqlNameByte(c) {
			return false
		}
	}
	return true
}

// Adjacent quoted and unquoted fragments belong to one shell word.
// A single, wholly quoted column name or the same word in a sentence
// does not establish a split program.
func splitProgram(b []byte) bool {
	if len(b) < 4 || len(b) > 64 {
		return false
	}
	if b[0] == ';' || b[0] == '|' {
		b = trimScalar(b[1:])
	}
	if operandStarts(b, "eval ") || operandStarts(b, "eval\t") {
		b = trimScalar(b[5:])
	}
	var buf [24]byte
	n, start := 0, 0
	var quote byte
	var joined bool
	for i, c := range b {
		switch c {
		case '\'', '"':
			if quote == 0 {
				quote = c
				start = n
			} else if quote == c {
				quote = 0
				joined = joined || n > 0 && (i+1 < len(b) || start > 0 && n > start)
			} else {
				return false
			}
		default:
			if !isASCIIAlphaByte(c) || n == len(buf) {
				return false
			}
			buf[n] = c
			n++
		}
	}
	return quote == 0 && joined && shellOperation(buf[:n])
}

// Validate a transfer-to-interpreter pipeline, including a transfer
// embedded after a long identifier. Both the producer and the receiving
// command are mandatory. No syntax is borrowed from a neighbouring value.
func transferReceiver(b []byte) bool {
	if len(b) < 12 || len(b) > 8192 {
		return false
	}
	b = trimScalar(b)
	if len(b) > 3 && operandStarts(b, "$(") && b[len(b)-1] == ')' {
		b = trimScalar(b[2 : len(b)-1])
	}
	// The right side is an interpreter name, never a path in prose.
	i := len(b)
	for i > 0 && b[i-1] != '|' && len(b)-i <= 32 {
		i--
	}
	if i == 0 || b[i-1] != '|' || i >= 2 && b[i-2] == '|' {
		return false
	}
	recv := trimScalar(b[i:])
	if fieldplan.ProgramClass(recv) != "shell" || string(programBase(recv)) == "su" {
		return false
	}
	p := trimScalar(b[:i-1])
	if len(p) == 0 {
		return false
	}
	start := 0
	for j := len(p) - 1; j >= 0 && len(p)-j <= 512; j-- {
		switch p[j] {
		case ';', '&', '|':
			start = j + 1
		}
		if start != 0 {
			break
		}
	}
	if start != 0 {
		before := trimScalar(p[:start-1])
		if len(before) != 0 && before[len(before)-1] == p[start-1] && p[start-1] != ';' {
			before = trimScalar(before[:len(before)-1])
		}
		for _, c := range before {
			if !sqlNameByte(c) && c != '=' && c != ';' && c != '.' && c != '-' {
				return false
			}
		}
		p = trimScalar(p[start:])
	}
	if len(p) > 512 {
		return false
	}
	name, arg := programWord(p)
	if string(programBase(name)) == "printf" || string(programBase(name)) == "echo" {
		body := unquoteOperand(arg)
		return shellOperation(body) || string(programBase(name)) == "printf" && len(body) < len(arg) && escapedProgramWord(body)
	}
	if fieldplan.ProgramClass(name) != "transfer" {
		return false
	}
	wget := string(programBase(name)) == "wget"
	stdout := !wget
	destination := false
	for n := 0; len(arg) > 0 && n < 5; n++ {
		word, rest := programWord(arg)
		if len(word) < 2 {
			return false
		}
		if word[0] != '-' {
			if destination {
				return false
			}
			host, _, _ := takeOperand(word, '/')
			if !browserAuthority(word) && !qualifiedName(host) {
				return false
			}
			destination, arg = true, rest
			continue
		}
		// Do not confuse an option's filename or form data with the
		// remote operand. wget needs an explicit standard output.
		if wget {
			switch string(word) {
			case "-q", "--quiet":
			case "-O-", "-qO-", "--output-document=-":
				stdout = true
			case "-O", "-qO", "--output-document":
				dest, tail := programWord(rest)
				if string(dest) != "-" {
					return false
				}
				rest, stdout = tail, true
			default:
				return false
			}
		} else {
			for _, c := range word[1:] {
				switch c {
				case 's', 'S', 'f', 'L', 'k', 'q', '4', '6':
				default:
					return false
				}
			}
		}
		arg = rest
	}
	return destination && stdout && len(arg) == 0
}

func programWord(b []byte) ([]byte, []byte) {
	if len(b) >= 48 {
		i, _ := wordDelimiters.Scan(b)
		return b[:i], trimScalar(b[i:])
	}
	i := 0
	for i < len(b) && b[i] != ' ' && b[i] != '\t' {
		i++
	}
	return b[:i], trimScalar(b[i:])
}
