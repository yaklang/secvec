package secvec

import "bytes"

func decimalWord(w []byte) bool {
	if len(w) == 0 {
		return false
	}
	for _, c := range w {
		if !jsonDigit(c) {
			return false
		}
	}
	return true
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
	if i := bytes.IndexByte(w, '/'); i >= 0 {
		w = w[:i]
	}
	label, domain, ok := bytes.Cut(w, []byte{'.'})
	if !ok || len(label) < 2 || len(label) > 63 || !qualifiedName(domain) {
		return false
	}
	switch {
	case label[0] == 0x60 && label[len(label)-1] == 0x60:
		return shellOperation(label[1 : len(label)-1])
	case label[0] != '$':
		return false
	case len(label) > 3 && label[1] == '(' && label[len(label)-1] == ')':
		return shellOperation(label[2 : len(label)-1])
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
	n, dots := 0, 0
	for i, c := range w {
		switch {
		case c == '.':
			if n == 0 || w[i-1] == '-' {
				return false
			}
			n, dots = 0, dots+1
			continue
		case !isASCIIAlphaByte(c) && !jsonDigit(c) && (c != '-' || n == 0):
			return false
		}
		n++
		if n > 63 {
			return false
		}
	}
	return dots > 0 && n > 0 && w[len(w)-1] != '-'
}
