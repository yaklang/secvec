package secvec

// A named input is only considered for a direct markup write. A
// previous occurrence could have declared, reassigned or sanitized it.
func (p *browserCode) namedHTMLInput(a, z int) bool {
	if z != a+1 || p.kind(a) != jsIdent || !inputName(p.text(a)) {
		return false
	}
	for i := 0; i < a; i++ {
		if p.sameName(i, a) {
			return false
		}
	}
	return true
}

func (p *browserCode) locationParameter(a, z int) bool {
	if !p.word(a, "new") || !p.word(a+1, "URL") || p.kind(a+2) != '(' {
		return false
	}
	i := a + 3
	if p.word(i, "window") && p.kind(i+1) == '.' {
		i += 2
	}
	if !p.word(i, "location") || p.kind(i+1) != ')' || p.kind(i+2) != '.' || !p.property(i+3, "searchParams", "get") {
		return false
	}
	return z == i+9 && p.kind(i+6) == '(' && p.kind(i+7) == jsString && p.kind(i+8) == ')'
}

func (p *browserCode) globalReceiver(i int) bool {
	return p.kind(i-1) != '.' && (p.word(i, "window") || p.word(i, "self") || p.word(i, "globalThis"))
}

// Only a code-taking API gives a literal this role. The inner expression
// has to establish a source of its own. Never interpret the delay,
// options, target name or arbitrary quoted JS as a second program.
func (p *browserCode) literalInvocation(i, a, z int) bool {
	if p.requireSource || z != a+1 || p.kind(a) != jsString {
		return false
	}
	b := p.text(a)
	switch {
	case p.word(i, "setTimeout"), p.word(i, "setInterval"), p.word(i, "eval"):
		if p.kind(i-1) == '.' && !p.globalReceiver(i-2) {
			return false
		}
	case p.word(i, "open") && p.kind(i-1) == '.' && p.globalReceiver(i-2),
		p.property(i-2, "location", "assign"), p.property(i-2, "location", "replace"):
		if !sliceHasPrefixASCII(b, "javascript:") {
			return false
		}
		b = b[11:]
	default:
		return false
	}
	return scriptBodyAction(b)
}

func (p *browserCode) computedCall(i, z, param int) bool {
	if i > 0 && p.kind(i-1) == '.' || !p.globalReceiver(i) || p.kind(i+1) != '[' {
		return false
	}
	j := int(p.t[i+1].match)
	return j+2 < z && p.kind(j+1) == '(' && int(p.t[j+1].match) < z && p.input(i+2, j, param)
}

// A selector result becomes active markup only at a DOM insertion.
// Regular selection and text operations do not consume HTML.
func (p *browserCode) selectorInsertion(i, z, param int) bool {
	if p.kind(i-1) != '.' || p.kind(i-2) != ')' || p.kind(i+1) != '(' || i+3 >= z ||
		!p.word(i, "appendTo") && !p.word(i, "prependTo") && !p.word(i, "insertBefore") && !p.word(i, "insertAfter") {
		return false
	}
	open := int(p.t[i-2].match)
	return (p.word(open-1, "$") || p.word(open-1, "jQuery")) && p.kind(open-2) != '.' &&
		p.kind(i+2) == jsString && p.kind(i+3) == ')' && p.input(open+1, i-2, param)
}

// An expression with a leading group is accepted only for a balanced,
// immediately called constructor. Do not inspect arbitrary fragments.
func (p *browserCode) groupedCall() bool {
	if p.kind(0) != '(' || !p.word(1, "new") || !p.word(2, "Function") || p.kind(3) != '(' {
		return false
	}
	j := int(p.t[0].match)
	z := p.n
	if p.kind(z-1) == ';' {
		z--
	}
	return int(p.t[3].match) == j-1 && p.kind(j+1) == '(' && int(p.t[j+1].match) == z-1
}
