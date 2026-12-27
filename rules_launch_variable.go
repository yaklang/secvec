package secvec

import (
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Bind a local literal to the name used in program position. This
// records an attempted invocation, not the value of a host variable.
// Do not expand inherited state, infer another shell, or join fields.
func nativeBinding(b []byte) bool {
	if len(b) < 9 || len(b) > 512 {
		return false
	}
	if b[0] == '%' {
		return nativeEnvironmentBoundary(b[1:])
	}
	op, rest := programWord(b)
	delayed := false
	if fieldplan.ProgramClass(op) == "windows" {
		var flag []byte
		flag, rest = programWord(rest)
		if eqFoldASCII(flag, "/v:on") {
			delayed = true
			flag, rest = programWord(rest)
		}
		if !eqFoldASCII(flag, "/c") || len(rest) < 4 {
			return false
		}
		if rest[0] == '"' {
			if rest[len(rest)-1] != '"' {
				return false
			}
			rest = trimScalar(rest[1 : len(rest)-1])
		}
		op, rest = programWord(rest)
	}
	if eqFoldASCII(op, "for") {
		return nativeIteration(rest)
	}
	if !eqFoldASCII(op, "set") {
		return false
	}
	assign, next, found := takeOperand(rest, '&')
	if !found || len(next) == 0 {
		return false
	}
	if next[0] == '&' {
		next = next[1:]
	}
	key, value, assigned := takeOperand(trimScalar(assign), '=')
	if !assigned || !fieldplan.TokenUnit(key).HasAny(fieldplan.UnitVariable) || len(value) == 0 {
		return false
	}
	next = trimScalar(next)
	head, after := programWord(next)
	called := eqFoldASCII(head, "call")
	if called {
		next = after
	}
	if len(next) < 3 || next[0] != '%' && !(delayed && next[0] == '!') {
		return false
	}
	ref, suffix, ok := takeOperand(next[1:], next[0])
	if !ok || !eqFoldASCII(ref, string(key)) {
		return false
	}
	// An argument list can belong to the definition or to the use.
	// Refuse to concatenate two lists or borrow arguments from another
	// field. Require a second expansion site for a complete invocation.
	if called || next[0] == '!' {
		name, args := programWord(value)
		if len(args) == 0 && len(suffix) != 0 && (suffix[0] == ' ' || suffix[0] == '\t') {
			args, suffix = trimScalar(suffix), nil
		}
		if len(args) != 0 {
			if len(suffix) != 0 {
				return false
			}
			switch {
			case eqFoldASCII(name, "ping"), eqFoldASCII(name, "ping.exe"):
				return networkOperand("ping", args)
			case eqFoldASCII(name, "nslookup"), eqFoldASCII(name, "nslookup.exe"):
				return networkOperand("", args)
			}
			return false
		}
	}
	if len(value)+len(suffix) > 48 {
		return false
	}
	var word [48]byte
	n := 0
	for i := 0; i < len(value); i++ {
		if value[i] == '^' {
			i++
			if i == len(value) || !isASCIIAlphaByte(value[i]) {
				return false
			}
		}
		if !isASCIIAlphaByte(value[i]) {
			return false
		}
		word[n] = value[i]
		n++
	}
	n += copy(word[n:], suffix)
	return nativeStatus(word[:n])
}

func nativeEnvironmentBoundary(b []byte) bool {
	key, rest, ok := takeOperand(b, '%')
	if !ok || !fieldplan.TokenUnit(key).HasAny(fieldplan.UnitVariable) {
		return false
	}
	rest = trimScalar(rest)
	if len(rest) < 2 || rest[0] != '&' {
		return false
	}
	if rest[1] == '&' {
		rest = rest[1:]
	}
	if !nativeStatus(trimScalar(rest[1:])) {
		return false
	}
	for _, name := range [...]string{"TEMP", "TMP", "PATH", "PATHEXT", "COMSPEC", "WINDIR", "SYSTEMROOT", "USERPROFILE", "APPDATA"} {
		if eqFoldASCII(key, name) {
			return true
		}
	}
	return false
}

// Iterating over a literal and capturing a program's output assign
// different roles. In the former case the body must invoke the bound
// word. In the latter the inner quoted word is the invocation.
func nativeIteration(b []byte) bool {
	key, b := programWord(b)
	capture := eqFoldASCII(key, "/f")
	if capture {
		key, b = programWord(b)
	}
	if len(key) != 2 || key[0] != '%' || !isASCIIAlphaByte(key[1]) {
		return false
	}
	in, b := programWord(b)
	if !eqFoldASCII(in, "in") || len(b) < 4 || b[0] != '(' {
		return false
	}
	val, after, closed := takeOperand(b[1:], ')')
	if !closed || len(after) == 0 || !trimWSLUT[after[0]] {
		return false
	}
	verb, body := programWord(trimScalar(after))
	if !eqFoldASCII(verb, "do") {
		return false
	}
	if len(body) > 0 && body[0] == '@' {
		body = body[1:]
	}
	val = trimScalar(val)
	if capture {
		consumer, arg := programWord(body)
		if !eqFoldASCII(consumer, "echo") || len(val) < 3 || val[0] != '\'' || val[len(val)-1] != '\'' {
			return false
		}
		val, body = val[1:len(val)-1], arg
	}
	return string(key) == string(body) && nativeStatus(val)
}
