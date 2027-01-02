package secvec

import "github.com/yaklang/secvec/internal/fieldplan"

// A call operator can put a quoted name into command position. Read
// only the name and its one complete argument. Never evaluate text,
// substitute variables, or let a literal supply a missing delimiter.
func nativeExpression(b []byte) bool {
	if len(b) < 9 || len(b) > 512 {
		return false
	}
	var op, body []byte
	switch asciiLowerLUT[b[0]] {
	case '&':
		var ok bool
		op, body, ok = nativeLiteral(trimScalar(b[1:]))
		if !ok {
			return false
		}
	case 'i', 0x60:
		op, body = programWord(b)
	default:
		return false
	}
	if !nativeSymbol(op, "iex") && !nativeSymbol(op, "invoke-expression") || len(body) < 3 || body[0] != '(' {
		return false
	}
	if value, rest, ok := nativeLiteral(body); ok {
		return len(rest) == 0 && (nativeStatus(value) || fieldplan.TokenUnit(value).HasAny(fieldplan.UnitOperation))
	}
	// An expression read from a remote document must have a matching
	// constructor, member, and argument. An object name alone is data.
	inside, member, ok := takeOperand(body[1:], ')')
	if !ok || len(member) == 0 || member[0] != '.' {
		return false
	}
	ctor, typ := programWord(trimScalar(inside))
	if !nativeSymbol(ctor, "new-object") || !webClientType(typ) {
		return false
	}
	open := findByte(member, '(')
	if open < 2 || !nativeSymbol(member[1:open], "downloadstring") {
		return false
	}
	value, rest, ok := nativeLiteral(member[open:])
	return ok && len(rest) == 0 && (remoteFile(value) || remoteFile(value, ".ps1", ".psm1"))
}

// A backtick can mark a character within a symbol. It cannot join
// different words or escape a separator in this grammar.
func nativeSymbol(b []byte, name string) bool {
	for i := 0; i < len(name); i++ {
		if len(b) != 0 && b[0] == 0x60 && isASCIIAlphaByte(name[i]) {
			b = b[1:]
		}
		if len(b) == 0 || asciiLowerLUT[b[0]] != name[i] {
			return false
		}
		b = b[1:]
	}
	return len(b) == 0
}

func webClientType(b []byte) bool {
	return nativeSymbol(b, "net.webclient") || nativeSymbol(b, "system.net.webclient")
}

func nativeLiteral(b []byte) (value, tail []byte, ok bool) {
	if len(b) < 5 || b[0] != '(' {
		return nil, nil, false
	}
	b = trimScalar(b[1:])
	if len(b) == 0 || b[0] != '"' && b[0] != '\'' {
		return nil, nil, false
	}
	quote := b[0]
	v, rest, found := takeOperand(b[1:], quote)
	rest = trimScalar(rest)
	if !found || len(v) == 0 || len(rest) == 0 || rest[0] != ')' ||
		quote == '\'' && findByte(v, 0x60) >= 0 || quote == '"' && (v[len(v)-1] == 0x60 || findByte(v, '$') >= 0) {
		return nil, nil, false
	}
	return v, trimScalar(rest[1:]), true
}

// One literal URI assignment, one consumer of that binding, and one
// explicit process operation in the same command argument. This
// identifies the combination, not what a receiver does with its input.
func assignedTransfer(b []byte) bool {
	b = trimScalar(b)
	if len(b) < 20 || b[0] != '$' {
		return false
	}
	name, rhs, assigned := takeOperand(b[1:], '=')
	name, rhs = trimScalar(name), trimScalar(rhs)
	if !assigned || !fieldplan.TokenUnit(name).HasAny(fieldplan.UnitVariable) || len(rhs) < 3 || rhs[0] != '\'' && rhs[0] != '"' {
		return false
	}
	uri, tail, closed := takeOperand(rhs[1:], rhs[0])
	tail = trimScalar(tail)
	if !closed || len(tail) < 2 || tail[0] != ';' || !remoteFile(uri) {
		return false
	}
	for _, c := range uri {
		if c <= 32 || c >= 127 || c == '$' || c == 0x60 || c == '|' || c == '"' || c == '\'' {
			return false
		}
	}
	request, receiver, pipe := takeOperand(tail[1:], '|')
	if !pipe {
		return false
	}
	read, arg := programWord(trimScalar(request))
	if !(nativeSymbol(read, "invoke-restmethod") || nativeSymbol(read, "irm") ||
		nativeSymbol(read, "invoke-webrequest") || nativeSymbol(read, "iwr")) {
		return false
	}
	if opt, v := programWord(arg); eqFoldASCII(opt, "-Uri") {
		arg = v
	}
	if len(arg) < 2 || arg[0] != '$' || !eqFoldASCII(arg[1:], string(name)) {
		return false
	}
	op, program := programWord(trimScalar(receiver))
	if !nativeSymbol(op, "start-process") && !nativeSymbol(op, "saps") {
		return false
	}
	if opt, v := programWord(program); eqFoldASCII(opt, "-FilePath") {
		program = v
	}
	return fieldplan.TokenUnit(program).HasAny(fieldplan.UnitNativeName | fieldplan.UnitNativePath)
}
