package secvec

import "github.com/yaklang/secvec/internal/fieldplan"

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
	if len(w) < 3 || len(w) > 253 {
		return false
	}
	h := destinationHost.Inspect(w)
	return qualifiedHost(&h)
}

func dnsRecordType(w []byte) bool {
	return eqFoldASCII(w, "a") || eqFoldASCII(w, "aaaa") || eqFoldASCII(w, "txt") ||
		eqFoldASCII(w, "mx") || eqFoldASCII(w, "cname") || eqFoldASCII(w, "ns") || eqFoldASCII(w, "ptr")
}

// Require an explicit probe label with a separate identifier and a
// qualified suffix. These labels have meaning only in a resolver's target
// slot. A bare URL, an arbitrary subdomain or a mention in a path is data.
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

// Only the program's option dialect is retained in the reducer.
func endpointTool(w []byte) string {
	if operandStarts(w, "/usr/bin/") {
		w = w[9:]
	} else if operandStarts(w, "/bin/") {
		w = w[5:]
	}
	switch string(w) {
	case "curl":
		return "curl"
	case "ping", "ping6":
		return "ping"
	case "dig":
		return "dig"
	case "getent":
		return "getent"
	}
	return ""
}
