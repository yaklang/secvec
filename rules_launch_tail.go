package secvec

import (
	"net/netip"

	"github.com/yaklang/secvec/internal/fieldplan"
)

// A status query alone is often a field name. Give it an execution role
// only when a separator interrupts a scalar, or a whole substitution is
// the value. Do not search for a command in arbitrary text or a URL.
func tailCue(m *[4]uint64) bool {
	const low = 1<<';' | 1<<'&' | 1<<'\n' | 1<<'\r'
	const high = 1<<('|'&63) | 1<<(0x60&63)
	return m[0]&low != 0 || m[1]&high != 0 || m[0]&(1<<'$'|1<<'(') == 1<<'$'|1<<'('
}

func interruptedAddressOperation(b []byte) bool {
	if len(b) < 10 || len(b) > 192 {
		return false
	}
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	for len(b) > 0 && trimWSLUT[b[len(b)-1]] {
		b = b[:len(b)-1]
	}
	return addressCommand(b)
}

func interruptedOperation(b []byte) bool {
	return interruptedOperationMasked(b, nil)
}

func interruptedOperationMasked(b []byte, m *[4]uint64) bool {
	if len(b) < 3 || len(b) > 192 {
		return false
	}
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	for len(b) > 0 && trimWSLUT[b[len(b)-1]] {
		b = b[:len(b)-1]
	}
	if len(b) < 3 {
		return false
	}
	c0 := b[0]
	if len(b) >= 10 && len(b) <= 160 && (jsonDigit(c0) || (c0|32) == 'h' || (c0|32) == 'i' || (c0|32) == 'a') &&
		(m == nil || (m[0]&(0x3ff<<'0') != 0 && maskHas(m, '.') &&
			(m[0]&(1<<8|1<<'\f'|1<<'\v'|1<<'%') != 0 || maskHas(m, 0x60) || maskHas(m, 0x85) || maskHas(m, 0xe2)))) &&
		addressCommand(b) {
		return true
	}
	if c0 == '$' {
		if quotedProgramBytes(b) {
			return true
		}
		if b[1] == '(' && b[len(b)-1] == ')' {
			return substitutedOperation(b[2 : len(b)-1])
		}
		if operandStarts(b, "$((") {
			return arithmeticThenCommand(b[3:])
		}
		return false
	}
	if c0 == '>' {
		return redirectedRead(b)
	}
	if c0 == 0x60 {
		return b[len(b)-1] == 0x60 && substitutedOperation(b[1:len(b)-1])
	}
	if (m == nil || m[0]&(1<<' '|1<<'\t') != 0) && (isASCIIAlphaByte(c0) || c0 == '/') && networkSequence(b) {
		return true
	}
	if !sqlNameByte(c0) && c0 != '.' && c0 != '-' && c0 != '\'' && c0 != '"' &&
		c0 != ';' && c0 != '|' && c0 != '&' && c0 != '\r' && c0 != '\n' {
		return false
	}

	i := 0
	for i < len(b) && b[i] != ';' && b[i] != '|' && b[i] != '&' && b[i] != '\r' && b[i] != '\n' {
		if !sqlNameByte(b[i]) && b[i] != '.' && b[i] != '-' && b[i] != ' ' && b[i] != '\t' && b[i] != '\'' && b[i] != '"' {
			return false
		}
		i++
	}
	if i == len(b) {
		return false
	}
	prefix, sep, tail := trimScalar(b[:i]), b[i], b[i+1:]
	double := (sep == '|' || sep == '&') && len(tail) > 0 && tail[0] == sep
	if double {
		tail = tail[1:]
	}
	tail = trimScalar(tail)
	if n := len(tail); n > 1 && tail[n-1] == '#' && trimWSLUT[tail[n-2]] {
		tail = trimScalar(tail[:n-1])
	}
	if len(tail) > 0 && tail[len(tail)-1] == ';' {
		tail = trimScalar(tail[:len(tail)-1])
	}
	if len(prefix) == 0 && (sep == ';' || sep == '|' || double) && separatedProgram(tail) {
		return true
	}
	// A launcher with its operands has the same semantics after a
	// separator as at the start of a field. A bare status noun still
	// needs the stricter prefix and separator checks below.
	invocation := appliedOperation(tail)
	if !invocation && !fieldplan.TokenUnit(tail).HasAny(fieldplan.UnitOperation) && !delayOperation(tail) && !nativeStatus(tail) {
		return false
	}
	if len(prefix) == 0 {
		return sep != '&' || double
	}
	// A quote terminating a literal is distinct from a paired quote
	// around the entire expression. Reject an unbounded text prefix.
	if c := prefix[len(prefix)-1]; c == '\'' || c == '"' {
		prefix = prefix[:len(prefix)-1]
		if len(prefix) == 0 {
			return true
		}
	}
	if jsonDigit(prefix[0]) {
		if len(prefix) <= 20 && fieldplan.TokenUnit(prefix).HasAny(fieldplan.UnitDecimal) {
			return true
		}
		a, err := netip.ParseAddr(string(prefix))
		return err == nil && a.Is4()
	}
	if invocation && fieldplan.TokenUnit(prefix).HasAny(fieldplan.UnitNativeName) {
		return true
	}
	if sep == ';' && fieldplan.TokenUnit(prefix).HasAny(fieldplan.UnitNativeName) {
		_, args := programWord(tail)
		if len(args) > 0 && (args[0] == '-' || args[0] == '/') && fieldplan.TokenUnit(tail).HasAny(fieldplan.UnitOperation) {
			return true
		}
	}
	if !isASCIIAlphaByte(prefix[0]) || sep == '&' && !double {
		return false
	}
	for _, c := range prefix {
		if !sqlNameByte(c) {
			return false
		}
	}
	// Single separators between two ordinary column names do not
	// prove a second operation.
	return double || string(tail) == "whoami" || delayOperation(tail)
}

// An arithmetic expansion is not a command. It may end a word before
// a separate statement. Require a closed numeric operation, a real
// boundary and an independent launch, with no substitution or eval.
func arithmeticThenCommand(b []byte) bool {
	expr, rest, ok := takeOperand(b, ')')
	if !ok || len(rest) < 3 || rest[0] != ')' {
		return false
	}
	rest = trimScalar(rest[1:])
	if len(rest) < 3 || rest[0] != ';' && rest[0] != '|' {
		return false
	}
	expr = trimScalar(expr)
	i := 0
	for i < len(expr) && jsonDigit(expr[i]) {
		i++
	}
	if i == 0 || i > 10 {
		return false
	}
	tail := trimScalar(expr[i:])
	if len(tail) < 2 || !productOperand(tail[1:], 1, false) {
		return false
	}
	switch tail[0] {
	case '+', '-', '*', '/', '%':
		op := trimScalar(rest[1:])
		return fieldplan.TokenUnit(op).HasAny(fieldplan.UnitOperation) || completeLaunchBytes(op)
	}
	return false
}

// Bare native names also occur in forms. Only use them with the
// interruption and prefix checks above, never as a standalone alert.
func nativeStatus(tail []byte) bool {
	switch fieldplan.NativeProgram(tail) {
	case "dir", "ipconfig", "systeminfo", "tasklist", "whoami", "hostname":
		return true
	}
	return false
}

// Leading command punctuation can assign an execution role to a
// receiver or transfer. Neither is a signal in an ordinary field list.
func separatedProgram(tail []byte) bool {
	if separatedWord(tail) {
		return true
	}
	if fieldplan.ProgramClass(tail) == "shell" && string(tail) != "su" {
		return true
	}
	i := 0
	for i < len(tail) && tail[i] != ' ' && tail[i] != '\t' {
		i++
	}
	if i == len(tail) || fieldplan.ProgramClass(tail[:i]) != "transfer" {
		return false
	}
	dest := trimScalar(tail[i:])
	return unbrokenTransfer(dest) && remoteFile(dest)
}

func delayOperation(b []byte) bool {
	return len(b) >= 7 && string(b[:5]) == "sleep" && (b[5] == ' ' || b[5] == '\t') &&
		len(b) <= 12 && fieldplan.TokenUnit(trimScalar(b[6:])).HasAny(fieldplan.UnitDecimal)
}
