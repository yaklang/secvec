package secvec

import (
	"net/netip"

	"github.com/yaklang/secvec/internal/fieldplan"
)

// A line separator inside text is common. Bind a control to a complete
// address on one side and exactly one command on the other. A percent
// spelling may be carried in a literal serialized address parameter.
func addressCommand(b []byte) bool {
	if len(b) < 10 || len(b) > 160 {
		return false
	}
	pair := false
	if !jsonDigit(b[0]) {
		k, v, ok := takeOperand(b, '=')
		if !ok || (!eqFoldASCII(k, "host") && !eqFoldASCII(k, "ip") && !eqFoldASCII(k, "address")) {
			return false
		}
		b, pair = v, true
	}
	i := 0
	for i < len(b) && i < 16 && (jsonDigit(b[i]) || b[i] == '.') {
		i++
	}
	if i < 7 || i >= len(b) {
		return false
	}
	var gap int
	v := b[i:]
	switch {
	case v[0] == 8 || v[0] == '\f' || v[0] == '\v' || v[0] == 0x85:
		gap = 1
	case operandStarts(v, "\u0085"):
		gap = 2
	case operandStarts(v, "\u2028") || operandStarts(v, "\u2029"):
		gap = 3
	case pair && sliceHasPrefixASCII(v, "%85"):
		gap = 3
	case pair && sliceHasPrefixASCII(v, "%c2%85"):
		gap = 6
	case pair && (sliceHasPrefixASCII(v, "%e2%80%a8") || sliceHasPrefixASCII(v, "%e2%80%a9")):
		gap = 9
	case len(v) >= 4 && v[0] == 0x60 && v[len(v)-1] == 0x60 && findByte(v[1:len(v)-1], 0x60) < 0:
		addr, err := netip.ParseAddr(string(b[:i]))
		return err == nil && addr.Is4() && substitutedOperation(trimScalar(v[1:len(v)-1]))
	default:
		return false
	}
	addr, err := netip.ParseAddr(string(b[:i]))
	if err != nil || !addr.Is4() {
		return false
	}
	op := trimScalar(v[gap:])
	return fieldplan.TokenUnit(op).HasAny(fieldplan.UnitOperation) || nativeStatus(op)
}

// A resolver or diagnostic invocation only contributes a boundary when
// its target is complete. Neither the host nor an isolated label counts.
func networkSequence(b []byte) bool {
	name, rest := programWord(b)
	// An unqualified cross-platform tool may use native command case.
	// Do not fold a POSIX path, arbitrary shell words, or option values.
	switch {
	case eqFoldASCII(name, "ping"):
		name = []byte("ping")
	case eqFoldASCII(name, "nslookup"):
		name = []byte("nslookup")
	}
	if fieldplan.ProgramClass(name) != "network" || len(rest) == 0 {
		return false
	}
	i := 0
	for i < len(rest) && rest[i] != ';' && rest[i] != '&' && rest[i] != '|' {
		i++
	}
	if i == 0 || i == len(rest) {
		return false
	}
	if !networkOperand(endpointTool(name), trimScalar(rest[:i])) {
		return false
	}
	if rest[i] != ';' && i+1 < len(rest) && rest[i] == rest[i+1] {
		i++
	}
	op := trimScalar(rest[i+1:])
	return fieldplan.TokenUnit(op).HasAny(fieldplan.UnitOperation) || nativeStatus(op) || delayOperation(op)
}

// The surrounding grammar must already establish a command boundary.
// A standalone name resolution or connectivity check is ordinary data.
func networkOperand(kind string, host []byte) bool {
	if kind == "ping" && len(host) > 0 && host[0] == '-' {
		flag, target := programWord(host)
		if len(flag) < 2 || flag[1] != 'c' && flag[1] != 'n' {
			return false
		}
		count := flag[2:]
		if len(count) == 0 {
			count, target = programWord(target)
		}
		if len(count) == 0 || len(count) > 3 || !fieldplan.TokenUnit(count).HasAny(fieldplan.UnitDecimal) {
			return false
		}
		host = target
	}
	if !qualifiedName(host) {
		return false
	}
	letters := false
	for _, c := range host {
		letters = letters || isASCIIAlphaByte(c)
	}
	if !letters {
		if addr, err := netip.ParseAddr(string(host)); err != nil || !addr.Is4() {
			return false
		}
	}
	return true
}

// A quoted word containing only byte escapes is still just data unless
// its entire decoded value names one known process operation. Reject a
// mixed alphabet, partial escape, control byte, or extra argument.
func quotedProgramBytes(b []byte) bool {
	if len(b) < 11 || len(b) > 131 || b[0] != '$' || b[1] != '\'' || b[len(b)-1] != '\'' {
		return false
	}
	return escapedProgramWord(b[2 : len(b)-1])
}

func escapedProgramWord(b []byte) bool {
	if len(b) < 8 || len(b) > 128 || len(b)%4 != 0 {
		return false
	}
	hex := b[1] == 'x'
	var op [32]byte
	n := 0
	for len(b) > 0 {
		if b[0] != '\\' || (b[1] == 'x') != hex {
			return false
		}
		var c byte
		if hex {
			a, x := hexNibble(b[2])
			d, y := hexNibble(b[3])
			if !x || !y {
				return false
			}
			c = a<<4 | d
		} else {
			if b[1] > '1' {
				return false
			}
			for _, v := range b[1:4] {
				if v < '0' || v > '7' {
					return false
				}
				c = c*8 + v - '0'
			}
		}
		if !isASCIIAlphaByte(c) {
			return false
		}
		op[n] = c
		n++
		b = b[4:]
	}
	return fieldplan.TokenUnit(op[:n]).HasAny(fieldplan.UnitOperation) || nativeStatus(op[:n])
}

// The leading separator already established a command position. Keep
// an adjacent substitution on the same word, with no free trailer.
func separatedWord(b []byte) bool {
	if len(b) < 6 {
		return false
	}
	if b[len(b)-1] == 0x60 {
		k := findByte(b, 0x60)
		if k > 0 && k < len(b)-2 && fieldplan.TokenUnit(b[:k]).HasAny(fieldplan.UnitOperation) && fieldplan.TokenUnit(b[k+1:len(b)-1]).HasAny(fieldplan.UnitOperation) {
			return true
		}
	}
	name, args := programWord(b)
	if string(programBase(name)) != "find" {
		return false
	}
	dir, args := programWord(args)
	key, pat := programWord(args)
	if string(dir) != "/" && string(dir) != "/etc" && string(dir) != "/root" {
		return false
	}
	if string(key) != "-name" && string(key) != "-iname" {
		return false
	}
	switch string(unquoteOperand(pat)) {
	case "*.conf", "*.key", "*.pem", "*.env", "*.kubeconfig", "*.p12", "*.kdbx":
		return true
	}
	return false
}

func redirectedRead(b []byte) bool {
	if len(b) < 12 || b[0] != '>' {
		return false
	}
	head, tail, ok := takeOperand(b[1:], '|')
	if !ok || string(trimScalar(head)) != "/dev/null" {
		return false
	}
	name, arg := programWord(trimScalar(tail))
	return string(programBase(name)) == "cat" && accessFile(arg)
}
