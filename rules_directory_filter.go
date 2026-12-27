package secvec

import "github.com/yaklang/secvec/internal/fieldplan"

// Attribute comparisons are not SQL predicates. Recognize a deliberately
// small, closed subset of directory searches. A wildcard, an escaped
// byte, a credential or a second expression defeats this interpretation.
func closedDirectorySearch(b []byte) bool {
	if len(b) < 7 || len(b) > 1024 {
		return false
	}
	b = trimASCIISpaceBytes(b)
	if sliceHasPrefixASCII(b, "ldap ") {
		head, rest, ok := takeOperand(b, ':')
		if !ok || len(head) > 40 {
			return false
		}
		heading := false
		for len(head) > 0 {
			word, tail, _ := takeOperand(head, ' ')
			head = tail
			for _, c := range word {
				if !isASCIIAlphaByte(c) {
					return false
				}
			}
			heading = heading || eqFoldASCII(word, "filter") || eqFoldASCII(word, "query")
		}
		if !heading {
			return false
		}
		b = trimASCIISpaceBytes(rest)
	}
	d := directoryReader{b: b}
	return d.filter(0, false) && len(d.b) == 0 && d.terms > 0
}

type directoryReader struct {
	b     []byte
	terms int
}

func (d *directoryReader) take(c byte) bool {
	if len(d.b) == 0 || d.b[0] != c {
		return false
	}
	d.b = d.b[1:]
	return true
}

func (d *directoryReader) filter(depth int, alternative bool) bool {
	if depth >= 6 || d.terms >= 20 || !d.take('(') || len(d.b) == 0 {
		return false
	}
	switch d.b[0] {
	case '&', '|':
		alternative = alternative || d.b[0] == '|'
		d.b = d.b[1:]
		n := 0
		for len(d.b) > 0 && d.b[0] == '(' {
			if !d.filter(depth+1, alternative) {
				return false
			}
			n++
		}
		return n >= 2 && d.take(')')
	case '!':
		d.b = d.b[1:]
		return d.filter(depth+1, true) && d.take(')')
	}
	d.terms++
	name := d.attribute()
	if !directoryLabel(name) || !d.take('=') {
		return false
	}
	dn := eqFoldASCII(name, "memberOf")
	// An alternative identity or negated group test may relax access.
	// Do not grant the data exception under a disjunction or negation.
	if alternative && (dn || eqFoldASCII(name, "uid") || eqFoldASCII(name, "objectClass")) {
		return false
	}
	if dn && (!eqFoldASCII(d.attribute(), "cn") || !d.take('=')) {
		return false
	}
	if !d.value() {
		return false
	}
	if dn {
		n := 0
		for d.take(',') {
			attr := d.attribute()
			if !eqFoldASCII(attr, "ou") && !eqFoldASCII(attr, "dc") || !d.take('=') || !d.value() {
				return false
			}
			n++
		}
		if n == 0 {
			return false
		}
	}
	return d.take(')')
}

func (d *directoryReader) attribute() []byte {
	b := d.b
	for len(d.b) > 0 && isASCIIAlphaByte(d.b[0]) {
		d.b = d.b[1:]
	}
	return b[:len(b)-len(d.b)]
}

func (d *directoryReader) value() bool {
	n := 0
	content := false
	for len(d.b) > 0 {
		c := d.b[0]
		if !sqlNameByte(c) && c != '-' && c != '.' && c != '@' && c != ' ' {
			break
		}
		content = content || isASCIIAlphaByte(c) || jsonDigit(c)
		n++
		d.b = d.b[1:]
	}
	return content && n <= 128
}

func directoryLabel(name []byte) bool {
	var key [16]byte
	if len(name) > len(key) {
		return false
	}
	for i, c := range name {
		key[i] = asciiLowerLUT[c]
	}
	switch string(key[:len(name)]) {
	case "cn", "sn", "uid", "ou", "dc", "mail", "objectclass", "memberof", "displayname", "givenname", "department":
		return true
	}
	return false
}

func directoryFilterAttr(attr []byte) bool {
	return directoryLabel(attr) || eqFoldASCII(attr, "password") || eqFoldASCII(attr, "userPassword") || eqFoldASCII(attr, "samaccountname")
}

// unescapeLDAPFilter resolves bounded RFC 4515 hex escapes for filter
// metacharacters (\28, \29, \2a, \3d, \00, \5c00) without heap allocation.
func unescapeLDAPFilter(b []byte, dst *[512]byte) (out []byte, escapedDelims, escapedNul bool) {
	if len(b) > len(dst) {
		return b, false, false
	}
	n := 0
	for i := 0; i < len(b); i++ {
		if b[i] == '\\' && i+2 < len(b) {
			// Double-escaped NUL: \\00 or \5c00
			if b[i+1] == '\\' && i+3 < len(b) && b[i+2] == '0' && b[i+3] == '0' {
				escapedNul = true
				i += 3
				continue
			}
			if (b[i+1] == '5' && (b[i+2]|32) == 'c') && i+4 < len(b) {
				d1, d2 := b[i+3], b[i+4]|32
				switch {
				case d1 == '0' && d2 == '0':
					escapedNul = true
					i += 4
					continue
				case d1 == '2' && d2 == '8':
					dst[n] = '('
					n++
					escapedDelims = true
					i += 4
					continue
				case d1 == '2' && d2 == '9':
					dst[n] = ')'
					n++
					escapedDelims = true
					i += 4
					continue
				case d1 == '2' && d2 == 'a':
					dst[n] = '*'
					n++
					escapedDelims = true
					i += 4
					continue
				case d1 == '3' && d2 == 'd':
					dst[n] = '='
					n++
					escapedDelims = true
					i += 4
					continue
				}
			}
			c1, c2 := b[i+1], b[i+2]|32
			switch {
			case c1 == '2' && c2 == '8':
				dst[n] = '('
				n++
				escapedDelims = true
				i += 2
				continue
			case c1 == '2' && c2 == '9':
				dst[n] = ')'
				n++
				escapedDelims = true
				i += 2
				continue
			case c1 == '2' && c2 == 'a':
				dst[n] = '*'
				n++
				escapedDelims = true
				i += 2
				continue
			case c1 == '3' && c2 == 'd':
				dst[n] = '='
				n++
				escapedDelims = true
				i += 2
				continue
			case c1 == '0' && c2 == '0':
				escapedNul = true
				i += 2
				continue
			}
		}
		dst[n] = b[i]
		n++
	}
	return dst[:n], escapedDelims, escapedNul
}

// directoryEscapedFilter matches a single complete filter (<attr>=<val>)
// only when its filter delimiters were RFC 4515 hex-escaped or compatibility-folded.
func directoryEscapedFilter(b []byte, requireWildcard bool) bool {
	d := directoryReader{b: b}
	for level := 0; level < 3; level++ {
		d.space()
		if !d.take('(') {
			return false
		}
		d.space()
		if d.take('|') || d.take('&') {
			continue
		}
		attr := d.attribute()
		if !directoryFilterAttr(attr) {
			return false
		}
		d.space()
		if !d.take('=') {
			return false
		}
		d.space()
		if d.take('*') {
			d.space()
			for level >= 0 {
				if !d.take(')') {
					return false
				}
				d.space()
				level--
			}
			return len(d.b) == 0
		}
		if requireWildcard || !d.value() {
			return false
		}
		d.space()
		for level >= 0 {
			if !d.take(')') {
				return false
			}
			d.space()
			level--
		}
		return len(d.b) == 0
	}
	return false
}

func directoryFoldedWildcard(b []byte) bool {
	return len(b) >= 6 && len(b) <= 256 && directoryEscapedFilter(b, true)
}

// A detached terminator or empty group must introduce a new directory
// assertion. Require both the boundary and the asserted wildcard, never
// infer a search from punctuation, a balanced filter, or a bare star.
func directoryTransition(b []byte) bool {
	if len(b) < 4 || len(b) > 512 {
		return false
	}
	if findByte(b, '\\') >= 0 {
		var dst [512]byte
		un, delims, nul := unescapeLDAPFilter(b, &dst)
		if nul && findByte(un, '*') >= 0 {
			valid := len(un) > 0
			for _, c := range un {
				if !sqlNameByte(c) && c != '*' && c != '(' && c != ')' && c != '&' && c != '|' && c != '!' && c != '=' && c != '-' && c != '.' && c != '\\' {
					valid = false
					break
				}
			}
			if valid {
				return true
			}
		}
		if delims {
			return directoryTransitionPlain(un) || directoryEscapedFilter(un, false)
		}
	}
	return directoryTransitionPlain(b)
}

func directoryIdentityKey(k []byte) bool {
	return eqFoldASCII(k, "username") || eqFoldASCII(k, "user") || eqFoldASCII(k, "uid") ||
		eqFoldASCII(k, "login") || eqFoldASCII(k, "cn") || eqFoldASCII(k, "samaccountname") ||
		eqFoldASCII(k, "mail") || eqFoldASCII(k, "email")
}

func directoryCredentialKey(k []byte) bool {
	return eqFoldASCII(k, "password") || eqFoldASCII(k, "passwd") || eqFoldASCII(k, "pwd") ||
		eqFoldASCII(k, "pass") || eqFoldASCII(k, "userPassword")
}

func pairedDirectoryWildcard(b []byte) bool {
	first, second, ok := takeOperand(b, '&')
	if !ok || findByte(second, '&') >= 0 {
		return false
	}
	k1, v1, ok1 := takeOperand(first, '=')
	k2, v2, ok2 := takeOperand(second, '=')
	if !ok1 || !ok2 || string(trimScalar(v1)) != "*" || string(trimScalar(v2)) != "*" {
		return false
	}
	k1, k2 = trimScalar(k1), trimScalar(k2)
	return directoryIdentityKey(k1) && directoryCredentialKey(k2) ||
		directoryCredentialKey(k1) && directoryIdentityKey(k2)
}

func parameterCompoundWildcard(b []byte) bool {
	key, rest, ok := takeOperand(b, '=')
	if !ok || len(key) == 0 || len(key) > 32 || !fieldplan.TokenUnit(key).HasAny(fieldplan.UnitNativeName) {
		return false
	}
	rest = trimScalar(rest)
	return len(rest) >= 8 && rest[0] == '(' && (rest[1] == '|' || rest[1] == '&') &&
		directoryEscapedFilter(rest, true)
}

func directoryTransitionPlain(b []byte) bool {
	if len(b) < 7 || len(b) > 512 || b[0] == '(' {
		return false
	}
	if pairedDirectoryWildcard(b) || parameterCompoundWildcard(b) {
		return true
	}
	d := directoryReader{b: b}
	attrPrefix := false
	lead := d.attribute()
	if len(lead) > 0 && directoryFilterAttr(lead) && len(d.b) > 0 && d.b[0] == '=' {
		d.b = d.b[1:]
		attrPrefix = true
	} else {
		d.b = b
	}
	valLen := 0
	for len(d.b) > 0 && (sqlNameByte(d.b[0]) || d.b[0] == '-' || d.b[0] == '.') {
		d.b = d.b[1:]
		valLen++
	}
	star := d.take('*')
	d.space()
	if d.take('(') {
		if !star {
			return false
		}
		if d.take(')') {
			d.space()
			if !d.take('|') && !d.take('&') {
				return false
			}
		} else if !d.take('|') && !d.take('&') {
			return false
		}
	} else if !d.take(')') {
		return false
	}
	d.space()
	if attrPrefix && (valLen > 0 || star) && d.take('*') {
		d.space()
		if len(d.b) == 0 {
			return true
		}
	}
	if valLen > 0 || star {
		r := d
		if r.take('(') {
			r.space()
			if r.take('&') || r.take('|') {
				r.space()
				if r.take(')') {
					r.space()
					_ = r.take(')')
					r.space()
					if len(r.b) == 0 {
						return true
					}
				}
			}
		}
	}
	for level := 0; level < 5; level++ {
		d.space()
		if !d.take('(') {
			return false
		}
		d.space()
		if d.take('|') || d.take('&') || d.take('!') {
			continue
		}
		attr := d.attribute()
		if !directoryFilterAttr(attr) {
			return false
		}
		d.space()
		if !d.take('=') {
			return false
		}
		d.space()
		if !d.take('*') {
			return false
		}
		d.space()
		return len(d.b) == 0 || d.b[0] == ')'
	}
	return false
}

func (d *directoryReader) space() {
	for len(d.b) > 0 && (d.b[0] == ' ' || d.b[0] == '\t' || d.b[0] == '\r' || d.b[0] == '\n') {
		d.b = d.b[1:]
	}
}

func directoryCue(m uint64) bool {
	const tokens = (1 << '(') | (1 << ')') | (1 << '*') | (1 << '=')
	return m&tokens == tokens
}
