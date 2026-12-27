package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// A dynamic parameter must be the complete output of a known operation.
// An environment placeholder in a template remains a literal here.
func processOutput(w []byte) bool {
	if len(w) < 4 {
		return false
	}
	if w[0] == 0x60 && w[len(w)-1] == 0x60 {
		return fieldplan.TokenUnit(w[1 : len(w)-1]).HasAny(fieldplan.UnitOperation)
	}
	return w[0] == '$' && w[1] == '(' && w[len(w)-1] == ')' && fieldplan.TokenUnit(w[2:len(w)-1]).HasAny(fieldplan.UnitOperation)
}

func qualifiedName(w []byte) bool {
	return ragel.InspectAddress(w)&ragel.AddressQualified != 0
}

func probeName(host []byte) bool {
	if len(host) < 9 || !qualifiedName(host) {
		return false
	}
	first, tail, _ := takeOperand(host, '.')
	marker, suffix, more := takeOperand(tail, '.')
	if !more {
		return false
	}
	for _, kind := range [...]string{"oast", "dnslog", "oob", "interactsh"} {
		if eqFoldASCII(marker, kind) && findByte(suffix, '.') > 0 ||
			len(first) > len(kind) && sliceHasPrefixASCII(first, kind) && fieldplan.TokenUnit(first[len(kind):]).HasAny(fieldplan.UnitDecimal) {
			return true
		}
	}
	return false
}
