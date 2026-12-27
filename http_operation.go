package secvec

import "github.com/yaklang/secvec/internal/fieldplan"

// Only an unassigned terminal can interrupt these structured headers.
// A parameter value, even if it names a program, belongs to the header
// grammar. Do not use this production for free text or product comments.
func headerOperation(name string, value []byte) bool {
	if len(value) < 4 || len(value) > 512 {
		return false
	}
	switch name {
	case "accept-language", "content-type", "authorization", "proxy-authorization", "x-auth-token", "x-api-key":
	default:
		return false
	}
	head, tail, ok := takeOperand(value, ';')
	if !ok {
		return false
	}
	tail = trimScalar(tail)
	if len(tail) == 0 {
		return false
	}
	switch name {
	case "accept-language":
		// Short language tags such as "id" can be mistaken for a
		// status command, even in a malformed language list.
		return orphanOperation(tail)
	case "content-type":
		major, minor, ok := takeOperand(head, '/')
		if !ok || len(major) == 0 || len(minor) == 0 {
			return false
		}
	}
	for _, c := range head {
		if !(sqlNameByte(c) || c == ' ' || c == '-' || c == '.' || c == '/' || c == '+' || c == '=') {
			return false
		}
	}
	return substitutedOperation(tail) || delayOperation(tail)
}

// The framer retained a separator followed by a complete, unkeyed
// fragment. A short flag or a standalone identifier is inconclusive.
func orphanOperation(b []byte) bool {
	if len(b) < 3 || len(b) > 512 {
		return false
	}
	return fragmentOperation(b, findByte(b, ' ') > 0 || findByte(b, '\t') > 0 || string(b) == "whoami" || string(b) == "printenv")
}

func fragmentOperation(b []byte, terminal bool) bool {
	return len(b) >= 3 && len(b) <= 512 && (appliedOperation(b) || delayOperation(b) || terminal && fieldplan.TokenUnit(b).HasAny(fieldplan.UnitOperation))
}
