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

func processDestination(w []byte) bool {
	if len(w) < 12 || w[len(w)-1] != ')' && w[len(w)-1] != 0x60 {
		return false
	}
	rest, ok := networkReference(w)
	if !ok || len(rest) < 5 {
		return false
	}
	if rest[0] == '/' && processOutput(rest[1:]) {
		return true
	}
	_, query, ok := takeOperand(rest, '?')
	if !ok {
		return false
	}
	name, value, ok := takeOperand(query, '=')
	return ok && fieldplan.TokenUnit(name).HasAny(fieldplan.UnitNativeName) && processOutput(value)
}

// Bind a local identity or a complete process substitution to the first
// label of an outbound address. A variable in text, in a URL path, or in
// a service-name template is not sufficient. Do not expand any input.
func processAddress(w []byte) bool {
	switch {
	case sliceHasPrefixASCII(w, "https://"):
		w = w[8:]
	case sliceHasPrefixASCII(w, "http://"):
		w = w[7:]
	}
	if len(w) < 6 || w[0] != '$' && w[0] != 0x60 {
		return false
	}
	if i := findByte(w, '/'); i >= 0 {
		w = w[:i]
	}
	label, domain, ok := takeOperand(w, '.')
	if !ok || len(label) < 2 || len(label) > 63 || !qualifiedName(domain) {
		return false
	}
	switch {
	case processOutput(label):
		return true
	case label[0] != '$':
		return false
	case len(label) > 3 && label[1] == '{' && label[len(label)-1] == '}':
		label = label[2 : len(label)-1]
	default:
		label = label[1:]
	}
	switch string(label) {
	case "USER", "USERNAME", "LOGNAME", "HOSTNAME", "HOST", "UID", "EUID", "COMPUTERNAME", "USERDOMAIN":
		return true
	}
	return false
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

func transferProbe(host []byte) bool {
	name, rest, _ := takeOperand(host, '/')
	return len(rest) == 0 && probeName(name)
}
