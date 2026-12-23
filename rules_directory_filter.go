package secvec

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

// A detached terminator or empty group must introduce a new directory
// assertion. Require both the boundary and the asserted wildcard, never
// infer a search from punctuation, a balanced filter, or a bare star.
func directoryTransition(b []byte) bool {
	if len(b) < 8 || len(b) > 512 || b[0] == '(' {
		return false
	}
	d := directoryReader{b: b}
	for len(d.b) > 0 && (sqlNameByte(d.b[0]) || d.b[0] == '-' || d.b[0] == '.') {
		d.b = d.b[1:]
	}
	star := d.take('*')
	d.space()
	if d.take('(') {
		if !star || !d.take(')') {
			return false
		}
		d.space()
		if !d.take('|') && !d.take('&') {
			return false
		}
	} else if !d.take(')') {
		return false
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
		if !directoryLabel(attr) && !eqFoldASCII(attr, "password") && !eqFoldASCII(attr, "userPassword") && !eqFoldASCII(attr, "samaccountname") {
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

func closedQueryCollision(raw []byte, family string) bool {
	switch family {
	case ClassNoSQLiLDAPi, ClassCodeWebShell, ClassSQLi:
		return closedDirectorySearch(raw)
	}
	return false
}
